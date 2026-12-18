import logging
import queue
import threading
from typing import Optional

from carrier import RawIPv4Carrier
from packet import (
    PACKET_TYPE_ACK,
    PACKET_TYPE_DATA,
    UINT16_MAX,
    PacketValidationError,
    build_packet,
    parse_packet,
)

INITIAL_SEQ = 0
DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_RETRIES = 3


class DeliveryError(RuntimeError):
    pass


class ReliableTransport:
    def __init__(
        self,
        carrier: RawIPv4Carrier,
        local_endpoint_id: int,
        peer_endpoint_id: int,
        session_id: int = 1,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")

        self.carrier = carrier
        self.local_endpoint_id = local_endpoint_id
        self.peer_endpoint_id = peer_endpoint_id
        self.session_id = session_id
        self.timeout = timeout
        self.max_retries = max_retries
        self.logger = logger or logging.getLogger(f"transport.{local_endpoint_id}")

        self._next_send_seq = INITIAL_SEQ
        self._expected_recv_seq = INITIAL_SEQ
        self._has_received_any = False

        self._send_lock = threading.Lock()
        self._ack_lock = threading.Lock()
        self._ack_event = threading.Event()
        self._awaiting_ack_seq: Optional[int] = None

        self._rx_queue: "queue.Queue[bytes]" = queue.Queue()
        self._stop_event = threading.Event()
        self._recv_thread: Optional[threading.Thread] = None
        self._started = False

    def start(self) -> None:
        if self._started:
            return
        self.carrier.open()
        self._stop_event.clear()
        self._recv_thread = threading.Thread(
            target=self._recv_loop,
            name=f"recv-ep-{self.local_endpoint_id}",
            daemon=True,
        )
        self._recv_thread.start()
        self._started = True
        self.logger.info(
            f"[TRANSPORT] Started (local_ep={self.local_endpoint_id}, "
            f"peer_ep={self.peer_endpoint_id}, session={self.session_id}, "
            f"initial_seq={INITIAL_SEQ}, timeout={self.timeout}s, max_retries={self.max_retries})"
        )

    def close(self) -> None:
        if not self._started:
            return
        self._stop_event.set()
        if self._recv_thread is not None:
            self._recv_thread.join(timeout=1.0)
            self._recv_thread = None
        self.carrier.close()
        self._started = False
        self.logger.info(f"[TRANSPORT] Stopped (local_ep={self.local_endpoint_id})")

    def send(self, payload: bytes) -> None:
        if not self._started:
            raise RuntimeError("ReliableTransport must be started before send()")

        with self._send_lock:
            seq = self._next_send_seq
            segment = build_packet(
                packet_type=PACKET_TYPE_DATA,
                src_endpoint_id=self.local_endpoint_id,
                dst_endpoint_id=self.peer_endpoint_id,
                session_id=self.session_id,
                seq_num=seq,
                ack_num=0,
                payload=payload,
            )
            total_attempts = self.max_retries + 1

            with self._ack_lock:
                self._awaiting_ack_seq = seq
                self._ack_event.clear()

            try:
                for attempt in range(1, total_attempts + 1):
                    if attempt == 1:
                        self.logger.info(
                            f"[SEND] ep={self.local_endpoint_id}->{self.peer_endpoint_id} "
                            f"DATA seq={seq} len={len(payload)} attempt={attempt}/{total_attempts}"
                        )
                    else:
                        self.logger.warning(
                            f"[RETRANSMIT] ep={self.local_endpoint_id}->{self.peer_endpoint_id} "
                            f"DATA seq={seq} len={len(payload)} attempt={attempt}/{total_attempts}"
                        )

                    self.carrier.send_segment(segment)

                    if self._ack_event.wait(timeout=self.timeout):
                        self._next_send_seq = (seq + 1) & UINT16_MAX
                        self.logger.info(
                            f"[SEND OK] ep={self.local_endpoint_id} DATA seq={seq} "
                            f"acked on attempt {attempt}/{total_attempts}"
                        )
                        return

                    self.logger.warning(
                        f"[TIMEOUT] ep={self.local_endpoint_id} no valid ACK for seq={seq} "
                        f"(attempt {attempt}/{total_attempts})"
                    )

                self.logger.error(
                    f"[FAILURE] ep={self.local_endpoint_id} delivery failed for seq={seq} "
                    f"after {total_attempts} attempts"
                )
                raise DeliveryError(
                    f"Failed to deliver DATA seq={seq} after {total_attempts} attempts"
                )
            finally:
                with self._ack_lock:
                    self._awaiting_ack_seq = None

    def receive(self, timeout: Optional[float] = None) -> Optional[bytes]:
        try:
            return self._rx_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def _send_ack(self, ack_num: int) -> None:
        ack_segment = build_packet(
            packet_type=PACKET_TYPE_ACK,
            src_endpoint_id=self.local_endpoint_id,
            dst_endpoint_id=self.peer_endpoint_id,
            session_id=self.session_id,
            seq_num=0,
            ack_num=ack_num,
            payload=b"",
        )
        self.logger.info(
            f"[SEND ACK] ep={self.local_endpoint_id}->{self.peer_endpoint_id} ack={ack_num}"
        )
        self.carrier.send_segment(ack_segment)

    def _recv_loop(self) -> None:
        while not self._stop_event.is_set():
            item = self.carrier.recv_segment()
            if item is None:
                continue

            segment, src_ip = item
            try:
                pkt = parse_packet(segment)
            except PacketValidationError as exc:
                self.logger.warning(
                    f"[REJECT] ep={self.local_endpoint_id} malformed packet from {src_ip}: {exc}"
                )
                continue

            # Ignore outgoing packets echoed back on same-host loopback
            if pkt.src_endpoint_id == self.local_endpoint_id:
                self.logger.debug(
                    f"[SELF FILTER] ep={self.local_endpoint_id} ignored own packet "
                    f"type={pkt.packet_type} seq={pkt.seq_num} ack={pkt.ack_num}"
                )
                continue

            if (
                pkt.src_endpoint_id != self.peer_endpoint_id
                or pkt.dst_endpoint_id != self.local_endpoint_id
                or pkt.session_id != self.session_id
            ):
                self.logger.debug(
                    f"[FILTER] ep={self.local_endpoint_id} ignored packet "
                    f"src={pkt.src_endpoint_id} dst={pkt.dst_endpoint_id} session={pkt.session_id}"
                )
                continue

            if pkt.packet_type == PACKET_TYPE_ACK:
                with self._ack_lock:
                    if (
                        self._awaiting_ack_seq is not None
                        and pkt.ack_num == self._awaiting_ack_seq
                    ):
                        self.logger.info(
                            f"[ACK OK] ep={self.local_endpoint_id} received ACK={pkt.ack_num}"
                        )
                        self._awaiting_ack_seq = None
                        self._ack_event.set()
                    else:
                        self.logger.warning(
                            f"[INVALID ACK] ep={self.local_endpoint_id} received ACK={pkt.ack_num}, "
                            f"awaiting={self._awaiting_ack_seq}"
                        )

            elif pkt.packet_type == PACKET_TYPE_DATA:
                if pkt.seq_num == self._expected_recv_seq:
                    self._has_received_any = True
                    self._expected_recv_seq = (self._expected_recv_seq + 1) & UINT16_MAX
                    self._rx_queue.put(pkt.payload)
                    self.logger.info(
                        f"[DATA OK] ep={self.local_endpoint_id} accepted seq={pkt.seq_num} "
                        f"len={pkt.payload_length}"
                    )
                    self._send_ack(pkt.seq_num)
                # Previous ACK may have been lost; re-ACK without delivering again
                elif (
                    self._has_received_any
                    and pkt.seq_num == ((self._expected_recv_seq - 1) & UINT16_MAX)
                ):
                    self.logger.warning(
                        f"[DUPLICATE DATA] ep={self.local_endpoint_id} duplicate seq={pkt.seq_num}; "
                        f"re-ACKing without redelivery"
                    )
                    self._send_ack(pkt.seq_num)
                else:
                    self.logger.warning(
                        f"[UNEXPECTED DATA] ep={self.local_endpoint_id} seq={pkt.seq_num}, "
                        f"expected={self._expected_recv_seq}; dropped"
                    )
