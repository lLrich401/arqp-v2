from __future__ import annotations

import struct
import time
from dataclasses import dataclass

from .constants import MAGIC, VERSION, PacketType, Priority
from .crypto import TAG_SIZE, make_tag_parts, verify_tag_parts
from .security import AEAD_TAG_SIZE, CLIENT_TO_SERVER, SecurityMode, decrypt_payload, encrypt_payload

# magic(2), version(1), type(1), priority(1), flags(1),
# connection_id(8), seq(4), sent_at_ms(8), deadline_ms(2),
# fec_group_id(4), fec_index(1), fec_k(1), fec_m(1), payload_len(2)
HEADER_FORMAT = "!2sBBBBQIQHIBBBH"
HEADER_STRUCT = struct.Struct(HEADER_FORMAT)
HEADER_SIZE = HEADER_STRUCT.size

UINT8_MAX = 0xFF
UINT16_MAX = 0xFFFF
UINT32_MAX = 0xFFFFFFFF
UINT64_MAX = 0xFFFFFFFFFFFFFFFF


@dataclass(slots=True)
class Packet:
    packet_type: PacketType
    priority: Priority
    connection_id: int
    seq: int
    payload: bytes = b""
    flags: int = 0
    flow_id: int = 0
    epoch: int = 0
    tick: int = 0
    deadline_ms: int = 0
    fec_group_id: int = 0
    fec_index: int = 0
    fec_k: int = 0
    fec_m: int = 0
    sent_at_ms: int = 0

    def is_expired(self, now_ms: int | None = None) -> bool:
        if self.deadline_ms <= 0 or self.sent_at_ms <= 0:
            return False
        now = now_ms if now_ms is not None else now_ms_epoch()
        return now - self.sent_at_ms > self.deadline_ms


def now_ms_epoch() -> int:
    return int(time.time() * 1000)


def _require_uint(name: str, value: int, max_value: int) -> None:
    if not isinstance(value, int) or value < 0 or value > max_value:
        raise ValueError(f"{name} must be an integer in range 0..{max_value}")


def _require_packet_type(value: PacketType | int) -> PacketType:
    try:
        return PacketType(value)
    except ValueError as exc:
        raise ValueError("packet_type must be a valid PacketType") from exc


def _require_priority(value: Priority | int) -> Priority:
    try:
        return Priority(value)
    except ValueError as exc:
        raise ValueError("priority must be a valid Priority") from exc


def _pack_header(packet: Packet) -> bytes:
    payload_len = len(packet.payload)
    packet_type = _require_packet_type(packet.packet_type)
    priority = _require_priority(packet.priority)
    _require_uint("flags", packet.flags, UINT8_MAX)
    _require_uint("connection_id", packet.connection_id, UINT64_MAX)
    _require_uint("seq", packet.seq, UINT32_MAX)
    _require_uint("sent_at_ms", packet.sent_at_ms, UINT64_MAX)
    _require_uint("deadline_ms", packet.deadline_ms, UINT16_MAX)
    _require_uint("fec_group_id", packet.fec_group_id, UINT32_MAX)
    _require_uint("fec_index", packet.fec_index, UINT8_MAX)
    _require_uint("fec_k", packet.fec_k, UINT8_MAX)
    _require_uint("fec_m", packet.fec_m, UINT8_MAX)
    _require_uint("payload_len", payload_len, UINT16_MAX)
    return HEADER_STRUCT.pack(
        MAGIC,
        VERSION,
        int(packet_type),
        int(priority),
        packet.flags,
        packet.connection_id,
        packet.seq,
        packet.sent_at_ms,
        packet.deadline_ms,
        packet.fec_group_id,
        packet.fec_index,
        packet.fec_k,
        packet.fec_m,
        payload_len,
    )


def _unpack_header(header: bytes) -> tuple[int, ...]:
    base_header = header[:HEADER_SIZE]
    (
        magic,
        version,
        packet_type,
        priority,
        flags,
        connection_id,
        seq,
        sent_at_ms,
        deadline_ms,
        fec_group_id,
        fec_index,
        fec_k,
        fec_m,
        payload_len,
    ) = HEADER_STRUCT.unpack(base_header)

    if magic != MAGIC:
        raise ValueError("invalid magic")
    if version != VERSION:
        raise ValueError("unsupported version")

    return (
        packet_type,
        priority,
        flags,
        0,
        connection_id,
        seq,
        0,
        0,
        deadline_ms,
        fec_group_id,
        fec_index,
        fec_k,
        fec_m,
        payload_len,
        sent_at_ms,
    )


def encode_packet(
    packet: Packet,
    secret_key: bytes,
    security_mode: SecurityMode | str = SecurityMode.HMAC,
    direction_id: int = CLIENT_TO_SERVER,
) -> bytes:
    mode = SecurityMode.parse(security_mode)
    header = _pack_header(packet)
    if mode == SecurityMode.NONE:
        return b"".join((header, packet.payload))
    if mode == SecurityMode.HMAC:
        tag = make_tag_parts(secret_key, header, packet.payload)
        return b"".join((header, tag, packet.payload))
    if mode == SecurityMode.AEAD:
        encrypted_payload = encrypt_payload(
            header,
            packet.payload,
            packet.seq,
            packet.connection_id,
            direction_id,
            secret_key,
        )
        return header + encrypted_payload
    raise ValueError(f"unsupported security mode: {mode}")


def decode_packet(
    raw: bytes,
    secret_key: bytes,
    security_mode: SecurityMode | str = SecurityMode.HMAC,
    direction_id: int = CLIENT_TO_SERVER,
) -> Packet:
    mode = SecurityMode.parse(security_mode)
    real_header_size = HEADER_SIZE
    if len(raw) < real_header_size:
        raise ValueError("packet too short")

    header = raw[:real_header_size]
    (
        packet_type,
        priority,
        flags,
        flow_id,
        connection_id,
        seq,
        epoch,
        tick,
        deadline_ms,
        fec_group_id,
        fec_index,
        fec_k,
        fec_m,
        payload_len,
        sent_at_ms,
    ) = _unpack_header(header)

    if mode == SecurityMode.NONE:
        payload = raw[real_header_size:]
    elif mode == SecurityMode.HMAC:
        if len(raw) < real_header_size + TAG_SIZE:
            raise ValueError("packet too short")
        tag = raw[real_header_size:real_header_size + TAG_SIZE]
        payload = raw[real_header_size + TAG_SIZE:]
        if not verify_tag_parts(secret_key, tag, header, payload):
            raise ValueError("invalid auth tag")
    elif mode == SecurityMode.AEAD:
        encrypted_payload = raw[real_header_size:]
        if len(encrypted_payload) < AEAD_TAG_SIZE:
            raise ValueError("packet too short")
        payload = decrypt_payload(
            header,
            encrypted_payload,
            seq,
            connection_id,
            direction_id,
            secret_key,
        )
    else:
        raise ValueError(f"unsupported security mode: {mode}")

    if payload_len != len(payload):
        raise ValueError("payload length mismatch")

    return Packet(
        packet_type=PacketType(packet_type),
        priority=Priority(priority),
        connection_id=connection_id,
        seq=seq,
        payload=payload,
        flags=flags,
        flow_id=flow_id,
        epoch=epoch,
        tick=tick,
        deadline_ms=deadline_ms,
        fec_group_id=fec_group_id,
        fec_index=fec_index,
        fec_k=fec_k,
        fec_m=fec_m,
        sent_at_ms=sent_at_ms,
    )
