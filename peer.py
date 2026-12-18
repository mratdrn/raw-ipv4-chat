import argparse
import logging
import sys
import threading
from typing import List, Optional

from carrier import FaultInjector, RawIPv4Carrier
from protocol import (
    MSG_BYE,
    MSG_CHAT,
    MSG_ERROR,
    MSG_HELLO,
    AppProtocolError,
    ChatSession,
    SessionState,
    make_bye,
    make_chat,
    make_hello,
)
from transport import (
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT,
    DeliveryError,
    ReliableTransport,
)


def parse_indices(raw: str) -> List[int]:
    if not raw.strip():
        return []
    return [int(part.strip()) for part in raw.split(",") if part.strip()]


def configure_logger(name: str, log_file: Optional[str]) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s [%(name)s] %(levelname)s %(message)s")

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def add_peer_arguments(
    parser: argparse.ArgumentParser,
    default_local_id: int,
    default_peer_id: int,
    default_name: str,
) -> None:
    parser.add_argument("--local-ip", default="127.0.0.1")
    parser.add_argument("--peer-ip", default="127.0.0.1")
    parser.add_argument("--local-id", type=int, default=default_local_id)
    parser.add_argument("--peer-id", type=int, default=default_peer_id)
    parser.add_argument("--session-id", type=int, default=1)
    parser.add_argument("--name", default=default_name)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--retries", type=int, default=DEFAULT_MAX_RETRIES)
    parser.add_argument("--log-file", default=None)
    parser.add_argument("--drop-data", default="")
    parser.add_argument("--drop-ack", default="")
    parser.add_argument("--corrupt-data", default="")
    parser.add_argument("--corrupt-ack", default="")
    parser.add_argument("--drop-all-data", action="store_true")
    parser.add_argument("--drop-all-ack", action="store_true")


def run_peer(args: argparse.Namespace, is_server: bool) -> int:
    role = "server" if is_server else "client"
    logger = configure_logger(role, args.log_file)
    faults = FaultInjector.from_iterables(
        drop_data=parse_indices(args.drop_data),
        drop_ack=parse_indices(args.drop_ack),
        corrupt_data=parse_indices(args.corrupt_data),
        corrupt_ack=parse_indices(args.corrupt_ack),
        drop_all_data=args.drop_all_data,
        drop_all_ack=args.drop_all_ack,
        logger=logger,
    )
    carrier = RawIPv4Carrier(
        local_ip=args.local_ip,
        peer_ip=args.peer_ip,
        fault_injector=faults,
        logger=logger,
    )
    transport = ReliableTransport(
        carrier=carrier,
        local_endpoint_id=args.local_id,
        peer_endpoint_id=args.peer_id,
        session_id=args.session_id,
        timeout=args.timeout,
        max_retries=args.retries,
        logger=logger,
    )
    session = ChatSession(local_name=args.name)
    stop_event = threading.Event()

    try:
        transport.start()
    except PermissionError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if is_server:
        print(
            f"Server '{args.name}' listening (local={args.local_ip} ep={args.local_id}, "
            f"peer={args.peer_ip} ep={args.peer_id}, session={args.session_id}). "
            f"Waiting for HELLO..."
        )
    else:
        print(
            f"Client '{args.name}' started (local={args.local_ip} ep={args.local_id}, "
            f"peer={args.peer_ip} ep={args.peer_id}, session={args.session_id}). "
            f"Sending HELLO..."
        )
        try:
            hello_bytes = session.build_outgoing(make_hello(args.name))
            transport.send(hello_bytes)
        except (AppProtocolError, DeliveryError) as exc:
            print(f"[SEND ERROR] Handshake HELLO failed: {exc}")
            transport.close()
            return 1

    exit_reason = "Server exited" if is_server else "Client exited"
    waiting_hint = (
        "[INFO] Session is not ACTIVE yet. Waiting for HELLO handshake."
        if is_server
        else "[INFO] Session is not ACTIVE yet. Waiting for server HELLO."
    )

    def input_loop() -> None:
        while not stop_event.is_set():
            line = sys.stdin.readline()
            if not line:
                break
            text = line.strip()
            if not text:
                continue
            if text.lower() == "/quit":
                if session.state != SessionState.CLOSED:
                    try:
                        payload = session.build_outgoing(make_bye(args.name, exit_reason))
                        transport.send(payload)
                    except (AppProtocolError, DeliveryError) as exc:
                        print(f"[SEND ERROR] Failed to send BYE: {exc}")
                stop_event.set()
                break
            if session.state != SessionState.ACTIVE:
                print(waiting_hint)
                continue
            try:
                payload = session.build_outgoing(make_chat(args.name, text))
                transport.send(payload)
            except (AppProtocolError, DeliveryError) as exc:
                print(f"[SEND ERROR] {exc}")

    input_thread = threading.Thread(target=input_loop, name=f"{role}-stdin", daemon=True)
    input_thread.start()

    try:
        while not stop_event.is_set():
            raw = transport.receive(timeout=0.2)
            if raw is None:
                continue

            msg, err_reply = session.handle_incoming(raw)
            if err_reply is not None:
                logger.warning("[APP] Sending ERROR reply for invalid/unexpected message")
                try:
                    transport.send(err_reply)
                except DeliveryError as exc:
                    print(f"[SEND ERROR] Failed to deliver ERROR reply: {exc}")
                continue

            if msg is None:
                continue

            if msg.msg_type == MSG_HELLO:
                if is_server:
                    print(f"[SESSION] Peer '{msg.sender}' connected (HELLO received).")
                    try:
                        hello_reply = session.build_outgoing(make_hello(args.name))
                        transport.send(hello_reply)
                        print("[SESSION] Handshake complete (ACTIVE). Type messages or /quit.")
                    except DeliveryError as exc:
                        print(f"[SEND ERROR] Failed to send HELLO reply: {exc}")
                        break
                else:
                    print(
                        f"[SESSION] Connected to '{msg.sender}' (ACTIVE). Type messages or /quit."
                    )
            elif msg.msg_type == MSG_CHAT:
                print(f"[{msg.sender}]: {msg.text}")
            elif msg.msg_type == MSG_ERROR:
                print(f"[PEER ERROR from {msg.sender}] {msg.code}: {msg.detail}")
            elif msg.msg_type == MSG_BYE:
                print(f"[SESSION] Peer '{msg.sender}' left ({msg.reason}). Closing.")
                stop_event.set()
                break
    except KeyboardInterrupt:
        label = "Server" if is_server else "Client"
        print(f"\n[SESSION] {label} interrupted.")
        if session.state != SessionState.CLOSED:
            try:
                payload = session.build_outgoing(make_bye(args.name, "Interrupted"))
                transport.send(payload)
            except (AppProtocolError, DeliveryError):
                pass
    finally:
        stop_event.set()
        transport.close()

    return 0
