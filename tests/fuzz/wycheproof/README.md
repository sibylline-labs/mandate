# Project Wycheproof vectors

Unmodified copies of four files from `testvectors_v1/` in [C2SP/wycheproof](https://github.com/C2SP/wycheproof) (Apache License 2.0), fetched on 2026-12-30 and compressed with `gzip -9n`. `tests/fuzz/lib/wycheproof.ts` checks the SHA-256 of each decompressed file before use.

| File | Tests |
|---|---|
| `ecdsa_secp256r1_sha256_test.json` | 484, ASN.1 DER signatures |
| `ecdsa_secp256r1_sha256_p1363_test.json` | 262, IEEE P1363 signatures |
| `json_web_signature_test.json` | 401 |
| `json_web_key_test.json` | 26 |

To update: download the new file, run `gzip -9n`, and change its hash in `tests/fuzz/lib/wycheproof.ts`.
