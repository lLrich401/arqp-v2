from __future__ import annotations

import struct
from dataclasses import dataclass
from itertools import combinations

from .constants import Priority
from .packet import Packet

FEC_REPAIR_MAGIC_V1 = b"FX"
FEC_REPAIR_MAGIC_V2 = b"F2"
FEC_REPAIR_MAGIC = FEC_REPAIR_MAGIC_V2
FEC_REPAIR_HEADER = "!2sB"
FEC_LENGTH_FORMAT = "!H"
FEC_SEQ_FORMAT = "!I"
FEC_REPAIR_HEADER_STRUCT = struct.Struct(FEC_REPAIR_HEADER)
FEC_LENGTH_STRUCT = struct.Struct(FEC_LENGTH_FORMAT)
FEC_SEQ_STRUCT = struct.Struct(FEC_SEQ_FORMAT)
GF_POLY = 0x11D
GF_SIZE = 256
GF_ORDER = GF_SIZE - 1

GF_EXP = [0] * (GF_ORDER * 2)
GF_LOG = [0] * GF_SIZE
_GF_MUL_TABLES: dict[int, list[int]] = {}
_FEC_COEFFICIENT_ROWS: dict[tuple[int, tuple[int, ...]], tuple[int, ...]] = {}

x = 1
for i in range(GF_ORDER):
    GF_EXP[i] = x
    GF_LOG[x] = i
    x <<= 1
    if x & GF_SIZE:
        x ^= GF_POLY
for i in range(GF_ORDER, GF_ORDER * 2):
    GF_EXP[i] = GF_EXP[i - GF_ORDER]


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


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return GF_EXP[GF_LOG[a] + GF_LOG[b]]


def gf_mul_table(coefficient: int) -> list[int]:
    table = _GF_MUL_TABLES.get(coefficient)
    if table is None:
        table = [gf_mul(value, coefficient) for value in range(GF_SIZE)]
        _GF_MUL_TABLES[coefficient] = table
    return table


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("cannot divide by zero in GF(256)")
    if a == 0:
        return 0
    return GF_EXP[(GF_LOG[a] - GF_LOG[b]) % GF_ORDER]


def gf_pow(a: int, power: int) -> int:
    if power == 0:
        return 1
    if a == 0:
        return 0
    return GF_EXP[(GF_LOG[a] * power) % GF_ORDER]


def fec_coefficient(repair_index: int, data_index: int) -> int:
    alpha = repair_index + 1
    return gf_pow(alpha, data_index)


def fec_coefficient_row(repair_index: int, data_indexes: tuple[int, ...]) -> tuple[int, ...]:
    key = (repair_index, data_indexes)
    row = _FEC_COEFFICIENT_ROWS.get(key)
    if row is None:
        row = tuple(fec_coefficient(repair_index, data_index) for data_index in data_indexes)
        _FEC_COEFFICIENT_ROWS[key] = row
    return row


def fec_coefficients(repair_index: int, data_count: int) -> tuple[int, ...]:
    return fec_coefficient_row(repair_index, tuple(range(data_count)))


def scale_bytes(chunk: bytes, coefficient: int, size: int) -> bytes:
    out = bytearray(size)
    table = gf_mul_table(coefficient)
    for i, value in enumerate(chunk):
        out[i] = table[value]
    return bytes(out)


def build_xor_repair(chunks: list[bytes]) -> bytes:
    return xor_bytes(chunks)


def build_weighted_repair(chunks: list[bytes], repair_index: int = 0) -> bytes:
    if repair_index == 0:
        return build_xor_repair(chunks)
    if not chunks:
        return b""
    max_len = max(len(chunk) for chunk in chunks)
    out = bytearray(max_len)
    for coefficient, chunk in zip(fec_coefficients(repair_index, len(chunks)), chunks, strict=True):
        table = gf_mul_table(coefficient)
        for i, value in enumerate(chunk):
            out[i] ^= table[value]
    return bytes(out)


def recover_one_missing(known_chunks: list[bytes], repair_chunk: bytes) -> bytes:
    return xor_bytes([*known_chunks, repair_chunk])


def build_repair_for_packets(packets: list[Packet], repair_index: int = 0) -> bytes:
    return build_weighted_repair([packet.payload for packet in packets], repair_index)


def encode_repair_payload(packets: list[Packet], repair_index: int = 0) -> bytes:
    repair = build_repair_for_packets(packets, repair_index)
    lengths = b"".join(FEC_LENGTH_STRUCT.pack(len(packet.payload)) for packet in packets)
    seqs = b"".join(FEC_SEQ_STRUCT.pack(packet.seq) for packet in packets)
    return FEC_REPAIR_HEADER_STRUCT.pack(FEC_REPAIR_MAGIC, len(packets)) + lengths + seqs + repair


def decode_repair_payload(payload: bytes) -> tuple[list[int] | None, bytes]:
    lengths, _seqs, repair = decode_repair_payload_metadata(payload)
    return lengths, repair


def decode_repair_payload_metadata(payload: bytes) -> tuple[list[int] | None, list[int] | None, bytes]:
    header_size = FEC_REPAIR_HEADER_STRUCT.size
    if len(payload) < header_size:
        return None, None, payload
    magic, count = FEC_REPAIR_HEADER_STRUCT.unpack(payload[:header_size])
    if magic not in {FEC_REPAIR_MAGIC_V1, FEC_REPAIR_MAGIC_V2}:
        return None, None, payload

    lengths_size = count * FEC_LENGTH_STRUCT.size
    if len(payload) < header_size + lengths_size:
        return None, None, payload

    lengths = [
        FEC_LENGTH_STRUCT.unpack_from(payload, header_size + i * FEC_LENGTH_STRUCT.size)[0]
        for i in range(count)
    ]

    seqs = None
    repair_offset = header_size + lengths_size
    if magic == FEC_REPAIR_MAGIC_V2:
        seq_size = FEC_SEQ_STRUCT.size
        seqs_size = count * seq_size
        if len(payload) < repair_offset + seqs_size:
            return None, None, payload
        seqs = [
            FEC_SEQ_STRUCT.unpack_from(payload, repair_offset + i * seq_size)[0]
            for i in range(count)
        ]
        repair_offset += seqs_size

    repair = payload[repair_offset:]
    return lengths, seqs, repair


def recover_missing_payload(
    data_packets: list[Packet],
    repair_payload: bytes,
    missing_fec_index: int,
    fec_k: int,
    missing_payload_len: int | None = None,
) -> bytes | None:
    if missing_fec_index < 0 or missing_fec_index >= fec_k:
        return None

    known_packets: list[Packet] = []
    known_indexes: set[int] = set()
    for packet in data_packets:
        if packet.fec_index == missing_fec_index:
            return None
        if packet.fec_index < 0 or packet.fec_index >= fec_k:
            return None
        if packet.fec_index in known_indexes:
            return None
        known_indexes.add(packet.fec_index)
        known_packets.append(packet)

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


def invert_matrix(matrix: list[list[int]]) -> list[list[int]] | None:
    size = len(matrix)
    work = [row[:] + [1 if i == j else 0 for j in range(size)] for i, row in enumerate(matrix)]

    for col in range(size):
        pivot = next((row for row in range(col, size) if work[row][col] != 0), None)
        if pivot is None:
            return None
        if pivot != col:
            work[col], work[pivot] = work[pivot], work[col]

        pivot_value = work[col][col]
        if pivot_value != 1:
            inverse = gf_div(1, pivot_value)
            work[col] = [gf_mul(value, inverse) for value in work[col]]

        for row in range(size):
            if row == col:
                continue
            factor = work[row][col]
            if factor == 0:
                continue
            work[row] = [
                value ^ gf_mul(factor, pivot_value)
                for value, pivot_value in zip(work[row], work[col], strict=True)
            ]

    return [row[size:] for row in work]


def solve_recovery_matrix(
    rows: list[list[int]],
    rhs_chunks: list[bytes],
    missing_count: int,
) -> list[bytes] | None:
    if missing_count == 0:
        return []
    if len(rows) < missing_count:
        return None

    selected_rows: tuple[int, ...] | None = None
    inverse: list[list[int]] | None = None
    for indexes in combinations(range(len(rows)), missing_count):
        candidate = [rows[index] for index in indexes]
        candidate_inverse = invert_matrix(candidate)
        if candidate_inverse is not None:
            selected_rows = indexes
            inverse = candidate_inverse
            break
    if selected_rows is None or inverse is None:
        return None

    selected_rhs = [rhs_chunks[index] for index in selected_rows]
    output_size = max((len(chunk) for chunk in selected_rhs), default=0)
    recovered = [bytearray(output_size) for _ in range(missing_count)]
    inverse_tables = [
        [gf_mul_table(coefficient) for coefficient in row]
        for row in inverse
    ]

    for offset in range(output_size):
        rhs_values = [
            chunk[offset] if offset < len(chunk) else 0
            for chunk in selected_rhs
        ]
        for missing_index in range(missing_count):
            value = 0
            for col in range(missing_count):
                value ^= inverse_tables[missing_index][col][rhs_values[col]]
            recovered[missing_index][offset] = value

    return [bytes(chunk) for chunk in recovered]


def choose_fec_m(k: int, loss_rate: float, safety_factor: float = 1.5, max_overhead: float = 0.25) -> int:
    raw_m = int((k * loss_rate * safety_factor) + 0.9999)
    max_m = max(0, int(k * max_overhead))
    return min(raw_m, max_m)
