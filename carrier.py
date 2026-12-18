from dataclasses import dataclass, field
import logging
import socket
import struct
import threading
from typing import Iterable, Optional, Set, Tuple

from packet import PACKET_TYPE_ACK, PACKET_TYPE_DATA

RAW_IP_PROTOCOL = 253


def _describe_segment(segment: bytes) -> str:
    if len(segment) >= 12:
        pkt_type = segment[1]
        seq_num, ack_num = struct.unpack("!HH", segment[8:12])
        if pkt_type == PACKET_TYPE_DATA:
            return f"DATA(seq={seq_num}, len={len(segment)})"
        if pkt_type == PACKET_TYPE_ACK:
            return f"ACK(ack={ack_num}, len={len(segment)})"
    if len(segment) >= 2:
        return f"TYPE({segment[1]}, len={len(segment)})"
    return f"RAW(len={len(segment)})"


@dataclass
class FaultInjector:
    drop_data_at: Set[int] = field(default_factory=set)
    drop_ack_at: Set[int] = field(default_factory=set)
    corrupt_data_at: Set[int] = field(default_factory=set)
    corrupt_ack_at: Set[int] = field(default_factory=set)
    drop_all_data: bool = False
    drop_all_ack: bool = False
    logger: Optional[logging.Logger] = None
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _data_count: int = field(default=0, init=False, repr=False)
    _ack_count: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        self.drop_data_at = set(self.drop_data_at)
        self.drop_ack_at = set(self.drop_ack_at)
        self.corrupt_data_at = set(self.corrupt_data_at)
        self.corrupt_ack_at = set(self.corrupt_ack_at)

    @classmethod
    def from_iterables(
        cls,
        drop_data: Iterable[int] = (),
        drop_ack: Iterable[int] = (),
        corrupt_data: Iterable[int] = (),
        corrupt_ack: Iterable[int] = (),
        drop_all_data: bool = False,
        drop_all_ack: bool = False,
        logger: Optional[logging.Logger] = None,
    ) -> "FaultInjector":
        return cls(
            drop_data_at=set(drop_data),
            drop_ack_at=set(drop_ack),
            corrupt_data_at=set(corrupt_data),
            corrupt_ack_at=set(corrupt_ack),
            drop_all_data=drop_all_data,
            drop_all_ack=drop_all_ack,
            logger=logger,
        )

    def apply(self, segment: bytes) -> Optional[bytes]:
        if len(segment) < 2:
            return segment

        pkt_type = segment[1]
        desc = _describe_segment(segment)

        with self._lock:
            if pkt_type == PACKET_TYPE_DATA:
                self._data_count += 1
                idx = self._data_count
                if self.drop_all_data or idx in self.drop_data_at:
                    if self.logger:
                        self.logger.info(f"[FAULT] DROPPED outgoing {desc} (DATA #{idx})")
                    return None
                if idx in self.corrupt_data_at:
                    mutated = bytearray(segment)
                    mutated[-1] ^= 0xFF
                    if self.logger:
                        self.logger.info(
                            f"[FAULT] CORRUPTED outgoing {desc} (DATA #{idx}, flipped last byte)"
                        )
                    return bytes(mutated)

            elif pkt_type == PACKET_TYPE_ACK:
                self._ack_count += 1
                idx = self._ack_count
                if self.drop_all_ack or idx in self.drop_ack_at:
                    if self.logger:
                        self.logger.info(f"[FAULT] DROPPED outgoing {desc} (ACK #{idx})")
                    return None
                if idx in self.corrupt_ack_at:
                    mutated = bytearray(segment)
                    mutated[-1] ^= 0xFF
                    if self.logger:
                        self.logger.info(
                            f"[FAULT] CORRUPTED outgoing {desc} (ACK #{idx}, flipped last byte)"
                        )
                    return bytes(mutated)

        return segment


def extract_ipv4_payload(raw_ip_packet: bytes) -> Tuple[str, str, int, bytes]:
    if len(raw_ip_packet) < 20:
        raise ValueError(f"IPv4 packet too short: {len(raw_ip_packet)} bytes")

    version = raw_ip_packet[0] >> 4
    if version != 4:
        raise ValueError(f"Not an IPv4 packet: version={version}")

    # ihl * 4 accounts for optional IPv4 header bytes beyond the standard 20 bytes
    ihl = raw_ip_packet[0] & 0x0F
    if ihl < 5:
        raise ValueError(f"Invalid IPv4 IHL: {ihl}")

    ip_header_len = ihl * 4
    if ip_header_len > len(raw_ip_packet):
        raise ValueError(
            f"IPv4 header length ({ip_header_len}) exceeds packet size ({len(raw_ip_packet)})"
        )

    total_length = struct.unpack("!H", raw_ip_packet[2:4])[0]
    protocol = raw_ip_packet[9]
    src_ip = socket.inet_ntoa(raw_ip_packet[12:16])
    dst_ip = socket.inet_ntoa(raw_ip_packet[16:20])

    if total_length == 0:
        payload = raw_ip_packet[ip_header_len:]
    else:
        if total_length < ip_header_len:
            raise ValueError(
                f"IPv4 total_length ({total_length}) < header_length ({ip_header_len})"
            )
        if total_length > len(raw_ip_packet):
            raise ValueError(
                f"Truncated IPv4 packet: total_length={total_length}, received={len(raw_ip_packet)}"
            )
        payload = raw_ip_packet[ip_header_len:total_length]

    return src_ip, dst_ip, protocol, payload


class RawIPv4Carrier:
    def __init__(
        self,
        local_ip: str = "127.0.0.1",
        peer_ip: str = "127.0.0.1",
        protocol: int = RAW_IP_PROTOCOL,
        recv_timeout: float = 0.2,
        fault_injector: Optional[FaultInjector] = None,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.local_ip = local_ip
        self.peer_ip = peer_ip
        self.protocol = protocol
        self.recv_timeout = recv_timeout
        self.fault_injector = fault_injector
        self.logger = logger
        self._sock: Optional[socket.socket] = None

    def open(self) -> None:
        if self._sock is not None:
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, self.protocol)
            # IP_HDRINCL=0 lets the OS build the IPv4 header
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 0)
            sock.bind((self.local_ip, 0))
            sock.settimeout(self.recv_timeout)
            self._sock = sock
            if self.logger:
                self.logger.info(
                    f"[CARRIER] Raw IPv4 socket opened (proto={self.protocol}, "
                    f"local={self.local_ip}, peer={self.peer_ip}, IP_HDRINCL=0)"
                )
        except OSError as exc:
            raise PermissionError(
                f"Failed to open raw IPv4 socket (proto={self.protocol}). "
                f"Run as Administrator on Windows or root/CAP_NET_RAW on Linux. "
                f"Original error: {exc}"
            ) from exc

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
                if self.logger:
                    self.logger.info("[CARRIER] Raw IPv4 socket closed")

    def send_segment(self, segment: bytes) -> None:
        if self._sock is None:
            raise RuntimeError("RawIPv4Carrier is not open")

        outgoing: Optional[bytes] = segment
        if self.fault_injector is not None:
            outgoing = self.fault_injector.apply(segment)
            if outgoing is None:
                return

        self._sock.sendto(outgoing, (self.peer_ip, 0))

    def recv_segment(self) -> Optional[Tuple[bytes, str]]:
        if self._sock is None:
            raise RuntimeError("RawIPv4Carrier is not open")

        try:
            raw_packet, _addr = self._sock.recvfrom(65535)
        except (socket.timeout, OSError):
            return None

        try:
            src_ip, _dst_ip, protocol, payload = extract_ipv4_payload(raw_packet)
        except ValueError as exc:
            if self.logger:
                self.logger.warning(f"[CARRIER] Dropped malformed IPv4 packet: {exc}")
            return None

        if protocol != self.protocol:
            return None

        if self.peer_ip and src_ip != self.peer_ip:
            return None

        return payload, src_ip
