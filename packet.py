from dataclasses import dataclass
import struct
import zlib

PROTOCOL_VERSION = 1
PACKET_TYPE_DATA = 1
PACKET_TYPE_ACK = 2
MAX_PAYLOAD_SIZE = 512

# 20-byte big-endian header: version, type, src_ep, dst_ep, session, seq, ack, len, reserved, crc32
HEADER_FORMAT = "!BBHHHHHHHI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
UINT16_MAX = 0xFFFF


class PacketValidationError(ValueError):
    pass


@dataclass(frozen=True)
class TransportPacket:
    version: int
    packet_type: int
    src_endpoint_id: int
    dst_endpoint_id: int
    session_id: int
    seq_num: int
    ack_num: int
    payload_length: int
    reserved: int
    checksum: int
    payload: bytes


def _validate_uint16(value: int, field_name: str, allow_zero: bool = True) -> None:
    min_val = 0 if allow_zero else 1
    if not isinstance(value, int) or isinstance(value, bool):
        raise PacketValidationError(f"{field_name} must be an integer")
    if value < min_val or value > UINT16_MAX:
        raise PacketValidationError(
            f"{field_name} out of range ({min_val}..{UINT16_MAX}): {value}"
        )


def compute_checksum(header_zero_checksum: bytes, payload: bytes) -> int:
    if len(header_zero_checksum) != HEADER_SIZE:
        raise PacketValidationError(
            f"Header size for checksum must be {HEADER_SIZE} bytes, got {len(header_zero_checksum)}"
        )
    return zlib.crc32(header_zero_checksum + payload) & 0xFFFFFFFF


def build_packet(
    packet_type: int,
    src_endpoint_id: int,
    dst_endpoint_id: int,
    session_id: int,
    seq_num: int,
    ack_num: int,
    payload: bytes = b"",
    version: int = PROTOCOL_VERSION,
) -> bytes:
    if version != PROTOCOL_VERSION:
        raise PacketValidationError(f"Unsupported version: {version}")
    if packet_type not in (PACKET_TYPE_DATA, PACKET_TYPE_ACK):
        raise PacketValidationError(f"Invalid packet type: {packet_type}")

    _validate_uint16(src_endpoint_id, "src_endpoint_id", allow_zero=False)
    _validate_uint16(dst_endpoint_id, "dst_endpoint_id", allow_zero=False)
    _validate_uint16(session_id, "session_id", allow_zero=True)
    _validate_uint16(seq_num, "seq_num", allow_zero=True)
    _validate_uint16(ack_num, "ack_num", allow_zero=True)

    if not isinstance(payload, (bytes, bytearray)):
        raise PacketValidationError("payload must be bytes")
    payload_bytes = bytes(payload)

    payload_length = len(payload_bytes)
    if payload_length > MAX_PAYLOAD_SIZE:
        raise PacketValidationError(
            f"Payload length {payload_length} exceeds MAX_PAYLOAD_SIZE ({MAX_PAYLOAD_SIZE})"
        )
    if packet_type == PACKET_TYPE_ACK and payload_length != 0:
        raise PacketValidationError("ACK packets must have an empty payload")

    reserved = 0
    header_zero = struct.pack(
        HEADER_FORMAT,
        version,
        packet_type,
        src_endpoint_id,
        dst_endpoint_id,
        session_id,
        seq_num,
        ack_num,
        payload_length,
        reserved,
        0,
    )
    checksum = compute_checksum(header_zero, payload_bytes)
    header = struct.pack(
        HEADER_FORMAT,
        version,
        packet_type,
        src_endpoint_id,
        dst_endpoint_id,
        session_id,
        seq_num,
        ack_num,
        payload_length,
        reserved,
        checksum,
    )
    return header + payload_bytes


def parse_packet(raw_bytes: bytes) -> TransportPacket:
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise PacketValidationError("raw_bytes must be bytes")
    data = bytes(raw_bytes)

    if len(data) < HEADER_SIZE:
        raise PacketValidationError(
            f"Packet too short: {len(data)} bytes (minimum {HEADER_SIZE})"
        )

    header_bytes = data[:HEADER_SIZE]
    payload = data[HEADER_SIZE:]

    (
        version,
        packet_type,
        src_endpoint_id,
        dst_endpoint_id,
        session_id,
        seq_num,
        ack_num,
        payload_length,
        reserved,
        received_checksum,
    ) = struct.unpack(HEADER_FORMAT, header_bytes)

    if version != PROTOCOL_VERSION:
        raise PacketValidationError(f"Invalid protocol version: {version}")
    if packet_type not in (PACKET_TYPE_DATA, PACKET_TYPE_ACK):
        raise PacketValidationError(f"Invalid packet type: {packet_type}")
    if src_endpoint_id == 0:
        raise PacketValidationError("src_endpoint_id must not be 0")
    if dst_endpoint_id == 0:
        raise PacketValidationError("dst_endpoint_id must not be 0")
    if reserved != 0:
        raise PacketValidationError(f"Reserved field must be 0, got {reserved}")
    if payload_length > MAX_PAYLOAD_SIZE:
        raise PacketValidationError(
            f"Payload length {payload_length} exceeds MAX_PAYLOAD_SIZE ({MAX_PAYLOAD_SIZE})"
        )
    if len(payload) != payload_length:
        raise PacketValidationError(
            f"Payload length mismatch: header={payload_length}, actual={len(payload)}"
        )
    if packet_type == PACKET_TYPE_ACK and payload_length != 0:
        raise PacketValidationError("ACK packet must not carry a payload")

    header_zero = struct.pack(
        HEADER_FORMAT,
        version,
        packet_type,
        src_endpoint_id,
        dst_endpoint_id,
        session_id,
        seq_num,
        ack_num,
        payload_length,
        reserved,
        0,
    )
    expected_checksum = compute_checksum(header_zero, payload)
    if received_checksum != expected_checksum:
        raise PacketValidationError(
            f"Checksum mismatch: received=0x{received_checksum:08X}, "
            f"expected=0x{expected_checksum:08X}"
        )

    return TransportPacket(
        version=version,
        packet_type=packet_type,
        src_endpoint_id=src_endpoint_id,
        dst_endpoint_id=dst_endpoint_id,
        session_id=session_id,
        seq_num=seq_num,
        ack_num=ack_num,
        payload_length=payload_length,
        reserved=reserved,
        checksum=received_checksum,
        payload=payload,
    )
