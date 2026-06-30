import pytest
from cryptography.exceptions import InvalidTag

from arqp import Packet, PacketType, Priority, decode_packet, encode_packet
from arqp.connection import ARQPConnection
from arqp.packet import _pack_header
from arqp.security import (
    CLIENT_TO_SERVER,
    SERVER_TO_CLIENT,
    SecurityMode,
    build_nonce,
    decrypt_payload,
    encrypt_payload,
    load_shared_key,
)

KEY = b"k" * 32


def test_aead_encrypt_decrypt_success():
    packet = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"secret")
    header = _pack_header(packet)

    encrypted = encrypt_payload(header, packet.payload, packet.seq, packet.connection_id, CLIENT_TO_SERVER, KEY)
    decrypted = decrypt_payload(header, encrypted, packet.seq, packet.connection_id, CLIENT_TO_SERVER, KEY)

    assert decrypted == packet.payload


def test_aead_decrypt_fails_when_payload_is_tampered():
    packet = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"secret")
    header = _pack_header(packet)
    encrypted = bytearray(encrypt_payload(header, packet.payload, packet.seq, packet.connection_id, CLIENT_TO_SERVER, KEY))
    encrypted[0] ^= 0x01

    with pytest.raises(InvalidTag):
        decrypt_payload(header, bytes(encrypted), packet.seq, packet.connection_id, CLIENT_TO_SERVER, KEY)


def test_aead_decrypt_fails_when_header_is_tampered():
    packet = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"secret")
    header = _pack_header(packet)
    encrypted = encrypt_payload(header, packet.payload, packet.seq, packet.connection_id, CLIENT_TO_SERVER, KEY)
    tampered_header = bytearray(header)
    tampered_header[4] ^= 0x01

    with pytest.raises(InvalidTag):
        decrypt_payload(bytes(tampered_header), encrypted, packet.seq, packet.connection_id, CLIENT_TO_SERVER, KEY)


def test_same_payload_different_seq_has_different_ciphertext():
    packet1 = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"same")
    packet2 = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 2, b"same")

    encrypted1 = encrypt_payload(_pack_header(packet1), packet1.payload, packet1.seq, packet1.connection_id, CLIENT_TO_SERVER, KEY)
    encrypted2 = encrypt_payload(_pack_header(packet2), packet2.payload, packet2.seq, packet2.connection_id, CLIENT_TO_SERVER, KEY)

    assert encrypted1 != encrypted2


def test_client_and_server_direction_use_different_nonces():
    client_nonce = build_nonce(1, 123, CLIENT_TO_SERVER)
    server_nonce = build_nonce(1, 123, SERVER_TO_CLIENT)

    assert client_nonce != server_nonce


def test_connection_id_low_bits_affect_aead_nonce():
    first = build_nonce(1, 0x1234567800000001, CLIENT_TO_SERVER)
    second = build_nonce(1, 0x1234567800000002, CLIENT_TO_SERVER)

    assert first != second


def test_hmac_and_aead_packet_modes_both_roundtrip():
    packet = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"payload")

    hmac_raw = encode_packet(packet, KEY, SecurityMode.HMAC, CLIENT_TO_SERVER)
    hmac_out = decode_packet(hmac_raw, KEY, SecurityMode.HMAC, CLIENT_TO_SERVER)
    aead_raw = encode_packet(packet, KEY, SecurityMode.AEAD, CLIENT_TO_SERVER)
    aead_out = decode_packet(aead_raw, KEY, SecurityMode.AEAD, CLIENT_TO_SERVER)

    assert hmac_out.payload == packet.payload
    assert aead_out.payload == packet.payload


def test_aead_connection_uses_shared_key_from_environment(monkeypatch):
    monkeypatch.setenv("ARQP_SHARED_KEY", "0123456789abcdef0123456789abcdef")
    sender = ARQPConnection(
        transport=None,
        connection_id=123,
        security_mode=SecurityMode.AEAD,
        tx_direction_id=CLIENT_TO_SERVER,
        rx_direction_id=SERVER_TO_CLIENT,
    )
    receiver = ARQPConnection(
        transport=None,
        connection_id=123,
        security_mode=SecurityMode.AEAD,
        tx_direction_id=SERVER_TO_CLIENT,
        rx_direction_id=CLIENT_TO_SERVER,
    )
    packet = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"payload")

    raw = encode_packet(packet, sender.secret_key, sender.security_mode, sender.tx_direction_id)
    decoded = receiver.decode_incoming_packet(raw, sender.tx_direction_id)

    assert sender.secret_key == b"0123456789abcdef0123456789abcdef"
    assert receiver.secret_key == sender.secret_key
    assert decoded.payload == packet.payload


def test_aead_decode_requires_sender_direction_id(monkeypatch):
    monkeypatch.setenv("ARQP_SHARED_KEY", "0123456789abcdef0123456789abcdef")
    sender = ARQPConnection(None, connection_id=123, security_mode=SecurityMode.AEAD, tx_direction_id=CLIENT_TO_SERVER)
    receiver = ARQPConnection(None, connection_id=123, security_mode=SecurityMode.AEAD)
    packet = Packet(PacketType.DATA, Priority.R2_PROTECTED, 123, 1, b"direction-sensitive")
    raw = encode_packet(packet, sender.secret_key, sender.security_mode, sender.tx_direction_id)

    decoded = receiver.decode_incoming_packet(raw, CLIENT_TO_SERVER)

    assert decoded.payload == packet.payload
    with pytest.raises(InvalidTag):
        receiver.decode_incoming_packet(raw, SERVER_TO_CLIENT)


def test_missing_aead_shared_key_prints_strong_warning(monkeypatch, capsys):
    import arqp.security as security_module

    monkeypatch.delenv("ARQP_SHARED_KEY", raising=False)
    security_module._WARNED_DEFAULT_KEY = False

    load_shared_key()

    err = capsys.readouterr().err
    assert "SECURITY WARNING" in err
    assert "not safe for production" in err
