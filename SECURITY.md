# Security Policy

ARQP-v2 is a research prototype. Do not use it as a production security transport.

## Supported Security Modes

- `SecurityMode.HMAC`: authenticates packets but does not encrypt payloads.
- `SecurityMode.AEAD`: encrypts payloads with ChaCha20-Poly1305 and authenticates headers as AAD.
- `SecurityMode.NONE`: test-only, no authentication, no encryption.

## AEAD Shared Key

Set a shared key before using AEAD outside local demos:

```powershell
$env:ARQP_SHARED_KEY = "replace-with-32-byte-or-high-entropy-secret"
```

If the value is not 32 bytes, ARQP-v2 hashes it to a 32-byte key.

If `ARQP_SHARED_KEY` is missing, ARQP-v2 falls back to a public development key so examples and tests still run. The program prints a strong warning. This fallback is not safe for production, shared networks, or real security testing.

## NONE Mode

`SecurityMode.NONE` is only for local tests. It is restricted to loopback IP peers by default unless `allow_insecure_remote=True` is explicitly passed.

## Reporting Vulnerabilities

For this research repository, report vulnerabilities through GitHub issues or private contact with the maintainer if public disclosure would expose a practical risk. Include:

- affected version or commit
- security mode
- reproduction steps
- expected and actual behavior
- packet captures or logs when useful

## Known Security Limitations

- No key exchange.
- No forward secrecy.
- No key rotation.
- Replay protection is a bounded in-memory window.
- HELLO validates metadata but is not a cryptographic handshake.
- The project is not production-ready.
