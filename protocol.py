from dataclasses import dataclass
from enum import Enum
import json
import threading
from typing import Dict, Optional, Set, Tuple

from packet import MAX_PAYLOAD_SIZE

MSG_HELLO = "HELLO"
MSG_CHAT = "CHAT"
MSG_BYE = "BYE"
MSG_ERROR = "ERROR"

_EXPECTED_FIELDS: Dict[str, Set[str]] = {
    MSG_HELLO: {"type", "sender"},
    MSG_CHAT: {"type", "sender", "text"},
    MSG_BYE: {"type", "sender", "reason"},
    MSG_ERROR: {"type", "sender", "code", "detail"},
}


class SessionState(Enum):
    INIT = "INIT"
    ACTIVE = "ACTIVE"
    CLOSED = "CLOSED"


class AppProtocolError(ValueError):
    pass


@dataclass(frozen=True)
class AppMessage:
    msg_type: str
    sender: str
    text: str = ""
    reason: str = ""
    code: str = ""
    detail: str = ""


def make_hello(sender: str) -> AppMessage:
    return AppMessage(msg_type=MSG_HELLO, sender=sender)


def make_chat(sender: str, text: str) -> AppMessage:
    return AppMessage(msg_type=MSG_CHAT, sender=sender, text=text)


def make_bye(sender: str, reason: str = "User exited") -> AppMessage:
    return AppMessage(msg_type=MSG_BYE, sender=sender, reason=reason)


def make_error(sender: str, code: str, detail: str) -> AppMessage:
    # Truncate detail so the serialized JSON fits within the 512-byte payload limit
    safe_detail = detail[:200] if isinstance(detail, str) else str(detail)[:200]
    return AppMessage(msg_type=MSG_ERROR, sender=sender, code=code, detail=safe_detail)


def _require_str(value, field_name: str, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise AppProtocolError(f"Field '{field_name}' must be a string")
    if not allow_empty and not value.strip():
        raise AppProtocolError(f"Field '{field_name}' must be a non-empty string")
    return value


def _to_wire_dict(msg: AppMessage) -> dict:
    sender = _require_str(msg.sender, "sender")
    if msg.msg_type == MSG_HELLO:
        return {"type": MSG_HELLO, "sender": sender}
    if msg.msg_type == MSG_CHAT:
        return {
            "type": MSG_CHAT,
            "sender": sender,
            "text": _require_str(msg.text, "text"),
        }
    if msg.msg_type == MSG_BYE:
        return {
            "type": MSG_BYE,
            "sender": sender,
            "reason": _require_str(msg.reason, "reason", allow_empty=True),
        }
    if msg.msg_type == MSG_ERROR:
        return {
            "type": MSG_ERROR,
            "sender": sender,
            "code": _require_str(msg.code, "code"),
            "detail": _require_str(msg.detail, "detail", allow_empty=True),
        }
    raise AppProtocolError(f"Unsupported message type: {msg.msg_type}")


def encode_message(msg: AppMessage) -> bytes:
    payload_dict = _to_wire_dict(msg)
    raw = json.dumps(
        payload_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(raw) > MAX_PAYLOAD_SIZE:
        raise AppProtocolError(
            f"Serialized message size ({len(raw)} bytes) exceeds MAX_PAYLOAD_SIZE ({MAX_PAYLOAD_SIZE})"
        )
    return raw


def decode_message(raw: bytes) -> AppMessage:
    if not isinstance(raw, (bytes, bytearray)):
        raise AppProtocolError("Message payload must be bytes")
    data = bytes(raw)
    if len(data) == 0:
        raise AppProtocolError("Empty application message")
    if len(data) > MAX_PAYLOAD_SIZE:
        raise AppProtocolError(
            f"Application message too large: {len(data)} bytes (max {MAX_PAYLOAD_SIZE})"
        )

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AppProtocolError(f"Invalid UTF-8 encoding: {exc}") from exc

    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AppProtocolError(f"Invalid JSON: {exc.msg}") from exc

    if not isinstance(obj, dict):
        raise AppProtocolError("Application message must be a JSON object")

    msg_type = obj.get("type")
    if not isinstance(msg_type, str) or msg_type not in _EXPECTED_FIELDS:
        raise AppProtocolError(f"Unknown or invalid message type: {msg_type!r}")

    expected_keys = _EXPECTED_FIELDS[msg_type]
    actual_keys = set(obj.keys())
    if actual_keys != expected_keys:
        missing = sorted(expected_keys - actual_keys)
        extra = sorted(actual_keys - expected_keys)
        raise AppProtocolError(
            f"Invalid fields for {msg_type}: missing={missing}, extra={extra}"
        )

    sender = _require_str(obj["sender"], "sender")

    if msg_type == MSG_HELLO:
        return AppMessage(msg_type=MSG_HELLO, sender=sender)
    if msg_type == MSG_CHAT:
        return AppMessage(
            msg_type=MSG_CHAT,
            sender=sender,
            text=_require_str(obj["text"], "text"),
        )
    if msg_type == MSG_BYE:
        return AppMessage(
            msg_type=MSG_BYE,
            sender=sender,
            reason=_require_str(obj["reason"], "reason", allow_empty=True),
        )
    return AppMessage(
        msg_type=MSG_ERROR,
        sender=sender,
        code=_require_str(obj["code"], "code"),
        detail=_require_str(obj["detail"], "detail", allow_empty=True),
    )


class ChatSession:
    def __init__(self, local_name: str) -> None:
        self.local_name = _require_str(local_name, "local_name")
        self._lock = threading.Lock()
        self.state = SessionState.INIT
        self._sent_hello = False
        self._received_hello = False

    def build_outgoing(self, msg: AppMessage) -> bytes:
        with self._lock:
            if msg.msg_type == MSG_HELLO:
                if self.state != SessionState.INIT:
                    raise AppProtocolError(
                        f"Cannot send HELLO in state {self.state.value}"
                    )
                encoded = encode_message(msg)
                self._sent_hello = True
                if self._received_hello:
                    self.state = SessionState.ACTIVE
                return encoded

            if msg.msg_type == MSG_CHAT:
                if self.state != SessionState.ACTIVE:
                    raise AppProtocolError(
                        f"Cannot send CHAT in state {self.state.value}"
                    )
                return encode_message(msg)

            if msg.msg_type == MSG_BYE:
                if self.state == SessionState.CLOSED:
                    raise AppProtocolError("Session is already CLOSED")
                encoded = encode_message(msg)
                self.state = SessionState.CLOSED
                return encoded

            return encode_message(msg)

    def handle_incoming(self, raw: bytes) -> Tuple[Optional[AppMessage], Optional[bytes]]:
        try:
            msg = decode_message(raw)
        except AppProtocolError as exc:
            err = encode_message(make_error(self.local_name, "BAD_FORMAT", str(exc)))
            return None, err

        with self._lock:
            if msg.msg_type == MSG_HELLO:
                if self.state == SessionState.INIT and not self._received_hello:
                    self._received_hello = True
                    if self._sent_hello:
                        self.state = SessionState.ACTIVE
                    return msg, None
                err = encode_message(
                    make_error(
                        self.local_name,
                        "BAD_STATE",
                        f"Unexpected HELLO in state {self.state.value}",
                    )
                )
                return None, err

            if msg.msg_type == MSG_CHAT:
                if self.state == SessionState.ACTIVE:
                    return msg, None
                err = encode_message(
                    make_error(
                        self.local_name,
                        "BAD_STATE",
                        f"Unexpected CHAT in state {self.state.value}",
                    )
                )
                return None, err

            if msg.msg_type == MSG_BYE:
                if self.state in (SessionState.INIT, SessionState.ACTIVE):
                    self.state = SessionState.CLOSED
                    return msg, None
                err = encode_message(
                    make_error(
                        self.local_name,
                        "BAD_STATE",
                        f"Unexpected BYE in state {self.state.value}",
                    )
                )
                return None, err

            # Never reply to an incoming ERROR with another ERROR
            return msg, None
