from enum import IntEnum

MAGIC = b"AQ"
VERSION = 3
MAX_PACKET_SIZE = 1200
DEFAULT_SECRET_KEY = b"arqp-v2-dev-secret-change-me"


class PacketType(IntEnum):
    DATA = 1
    ACK = 2
    NACK = 3
    FEC = 4
    HELLO = 5
    CLOSE = 6
    METRIC = 7


class Priority(IntEnum):
    R0_DISPOSABLE = 0
    R1_FRESH = 1
    R2_PROTECTED = 2
    R3_CRITICAL = 3


class CongestionState(IntEnum):
    NORMAL = 0
    WARNING = 1
    CONGESTED = 2
    CRITICAL = 3
