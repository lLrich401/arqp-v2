# Threat Model

ARQP-v2 is a research prototype. Its security modes help compare protocol behavior, but they do not make the project production-ready.

## HMAC Protection

HMAC mode protects packet integrity and authenticity for parties that share the secret key. It detects tampering of the header or payload before the receiver accepts the packet.

HMAC does not provide confidentiality. Payload bytes remain visible on the network.

## AEAD Protection

AEAD mode uses ChaCha20-Poly1305. The payload is encrypted, and the fixed header is authenticated as associated data.

AEAD protects:

- payload confidentiality
- payload integrity
- header integrity for authenticated header fields
- direction separation through direction-specific nonce material

## Replay Windows

ARQP-v2 tracks recently seen DATA and control sequence numbers. Duplicate DATA delivery and duplicate control reprocessing are suppressed within bounded windows.

Limits:

- replay windows are in-memory only
- replay windows are finite
- session resumption and key rotation are not implemented

## Key Management Limits

AEAD uses a pre-shared key model through `ARQP_SHARED_KEY`.

Not implemented:

- key exchange
- certificate validation
- forward secrecy
- key rotation
- identity binding beyond configured shared secret use

If `ARQP_SHARED_KEY` is missing, demos fall back to a public development key. That fallback is unsafe outside local demos/tests.

## NONE Mode

`SecurityMode.NONE` has no authentication and no encryption. It is restricted to loopback IP peers by default and should be used only for controlled local tests.

## Production Warning

Do not deploy ARQP-v2 as a production transport security layer. Treat it as a competition/research prototype for evaluating realtime recovery behavior.
