from __future__ import annotations

import struct
from dataclasses import dataclass
from .constants import Priority
from .packet import Packet


FEC_REPAIR_MAGIC = b"FX"
FEC_REPAIR_HEADER = "!2sB"
FEC_LENGTH_FORMAT = "!H"


@dataclass(slots=True)
class FECBlock:
    priority: Priority
    group_id: int
    k: int
    data: dict[int, bytes]
    repair: bytes | None = None


@dataclass(frozen=True, slots=True)
class FECGroupKey:
    priority: Priority
    group_id: int


def xor_bytes(chunks: list[bytes]) -> bytes:
    if not chunks:
        return b""
    max_len = max(len(c) for c in chunks)
    out = bytearray(max_len)
    for chunk in chunks:
        for i, value in enumerate(chunk):
            out[i] ^= value
    return bytes(out)


def build_xor_repair(chunks: list[bytes]) -> bytes:
    return xor_bytes(chunks)


def recover_one_missing(known_chunks: list[bytes], repair_chunk: bytes) -> bytes:
    return xor_bytes([*known_chunks, repair_chunk])


def build_repair_for_packets(packets: list[Packet]) -> bytes:
    return build_xor_repair([packet.payload for packet in packets])


def encode_repair_payload(packets: list[Packet]) -> bytes:
    repair = build_repair_for_packets(packets)
    lengths = b"".join(struct.pack(FEC_LENGTH_FORMAT, len(packet.payload)) for packet in packets)
    return struct.pack(FEC_REPAIR_HEADER, FEC_REPAIR_MAGIC, len(packets)) + lengths + repair


def decode_repair_payload(payload: bytes) -> tuple[list[int] | None, bytes]:
    header_size = struct.calcsize(FEC_REPAIR_HEADER)
    if len(payload) < header_size:
        return None, payload
    magic, count = struct.unpack(FEC_REPAIR_HEADER, payload[:header_size])
    if magic != FEC_REPAIR_MAGIC:
        return None, payload
    lengths_size = count * struct.calcsize(FEC_LENGTH_FORMAT)
    if len(payload) < header_size + lengths_size:
        return None, payload
    lengths = [
        struct.unpack(FEC_LENGTH_FORMAT, payload[header_size + i * 2:header_size + (i + 1) * 2])[0]
        for i in range(count)
    ]
    repair = payload[header_size + lengths_size:]
    return lengths, repair


def recover_missing_payload(
    data_packets: list[Packet],
    repair_payload: bytes,
    missing_fec_index: int,
    fec_k: int,
    missing_payload_len: int | None = None,
) -> bytes | None:
    known_packets = [packet for packet in data_packets if packet.fec_index != missing_fec_index]
    if len(known_packets) != len(data_packets):
        return None
    if len(known_packets) != fec_k - 1:
        return None

    lengths, repair = decode_repair_payload(repair_payload)
    recovered = recover_one_missing([packet.payload for packet in known_packets], repair)
    target_len = missing_payload_len
    if target_len is None and lengths is not None and 0 <= missing_fec_index < len(lengths):
        target_len = lengths[missing_fec_index]
    if target_len is not None:
        return recovered[:target_len]
    return recovered


def choose_fec_m(k: int, loss_rate: float, safety_factor: float = 1.5, max_overhead: float = 0.25) -> int:
    raw_m = int((k * loss_rate * safety_factor) + 0.9999)
    max_m = max(0, int(k * max_overhead))
    return min(raw_m, max_m)
