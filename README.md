# binaric-auth

A clean, reusable Binaric library for web authentication primitives: strict
Base64url (RFC 4648 §5), HTTP `Authorization` header parsing, and JWT
signing/verification (HS256 and EdDSA).

All code is written in Binaric `.sexpr` RVSDG graphs. No Python, JS, or Rust.
Zero external dependencies.

## Bundle targets

| Target | Effects | Output | Exports |
| --- | --- | --- | --- |
| `binaric-auth-pure` | `[]` (pure) | `dist/binaric-auth-pure.bnr` | Base64url, Bearer/Basic parsing, JWT splitting/signing-input, exp/nbf time validation (7 roots) |
| `binaric-auth-crypto` | `["crypto"]` | `dist/binaric-auth-crypto.bnr` | HS256 (via `hmac_sha256_sign` / `hmac_sha256_verify`) and EdDSA (via `sign_ed25519` / `verify_ed25519`) (4 roots) |

The pure bundle denies every effect
(`io`, `kv`, `secret`, `clock`, `http`, `fs`, `net`, `crypto`, `hw`, `raw`,
`sched`, `proc`, `env`), so it is safe to run in a default-deny sandbox.

## Public roots

### `binaric-auth-pure` (`[]`)

| Root | Signature |
| --- | --- |
| `base64url_encode` | `(bytes data) -> (str)` |
| `base64url_decode` | `(str b64u) -> (bool ok, bytes data)` |
| `bearer_token_parse` | `(str auth_header) -> (bool ok, str token)` |
| `basic_auth_parse` | `(str auth_header) -> (bool ok, str user, str pass)` |
| `jwt_decode_parts` | `(str token) -> (bool ok, str header_json, str payload_json, bytes sig)` |
| `jwt_signing_input` | `(str token) -> (bool ok, bytes signing_input)` |
| `jwt_check_time` | `(i64 now_sec, i64 nbf, bool has_nbf, i64 exp, bool has_exp, i64 leeway_sec) -> (bool ok)` |

### `binaric-auth-crypto` (`[crypto]`)

| Root | Signature |
| --- | --- |
| `jwt_sign_hs256` | `((cap key:hmac_sha256), str header_json, str payload_json) -> ((cap key:hmac_sha256), bool ok, str token)` |
| `jwt_verify_hs256` | `((cap key:hmac_sha256), str token) -> ((cap key:hmac_sha256), bool valid, str payload_json)` |
| `jwt_sign_eddsa` | `((cap key:ed25519), str payload_json) -> ((cap key:ed25519), bool ok, str token)` |
| `jwt_verify_eddsa` | `(bytes pubkey, str token) -> (bool valid, str payload_json)` |

## Behavior notes

- **Base64url** is the strict RFC 4648 §5 variant: alphabet `A-Z a-z 0-9 - _`,
  no `=` padding, and it rejects whitespace, `+`, `/`, `=`, `length mod 4 == 1`,
  and non-zero unused trailing padding bits. Encoding/decoding is chunked in
  `<= 32 KiB` buffers joined with `bytes_concat`, so payloads larger than
  65,535 bytes round-trip cleanly.
- **`bearer_token_parse`** matches the scheme ASCII case-insensitively, requires
  one or more spaces/tabs (`0x20`/`0x09`), trims trailing OWS, and rejects
  empty tokens or any whitespace/control byte inside the token.
- **`basic_auth_parse`** accepts padded or unpadded standard Base64 (`+`/`/`
  alphabet) and splits the UTF-8-decoded credential on the first `:`; it
  rejects missing `:`, invalid Base64, whitespace inside the token, and invalid
  UTF-8.
- **Constant-time verification** is delegated to the bedrock verifiers
  (`hmac_sha256_verify`, `verify_ed25519`) — this library never compares MAC
  tags with `bytes_eq`.
- HS256 keys can be injected from the host key store for known-answer tests:
  `key_open_hmac_sha256((cap keystore), slot)` plus
  `--key-slot hs256=file://<32-byte-key>` and `--allow-keystore`.
  `test/oracle.py` uses this to prove the HS256 signature matches
  `Python hmac.new(key, msg, hashlib.sha256)`.

## Security notes

- `jwt_verify_hs256` verifies the signature **only** against the caller's HMAC
  key. It does **not** consult an `alg` claim, and it does **not** enforce
  `exp`/`nbf`. Callers must:
  1. `jwt_decode_parts` to read the actual `header_json`/`payload_json` and
     confirm `alg` is `HS256`, then
  2. `jwt_check_time` to enforce `nbf`/`exp` with a suitable leeway.
- `jwt_check_time` uses overflow-safe comparisons (`nbf` is inclusive, `exp` is
  strictly exclusive) and rejects negative leeway.
- `jwt_verify_eddsa` checks `pubkey` is 32 bytes, `sig` is 64 bytes, and uses
  `verify_ed25519` directly.

## Published packages

The library ships as two signed packages in one catalog published at
<https://lpreimesberger.github.io/binaric-auth>. Trust keys are committed in
[`keys/`](keys/).

| package | effects | bundle id |
| --- | --- | --- |
| `binaric-auth-pure` | none (pure) | `c43e676dc0556985a07dc1d5561a25c6151ecdd99fd1ae6e52eed02689d817be` |
| `binaric-auth-crypto` | `crypto` | `81b3ea5efcfa440df5a8bb305cce525f3d6f49e1a85a9893f5984bffee751f59` |

Both records are `seq` 1, license `MIT`, author fingerprint
`d330227ca04ca3303d74d0ba31b67f207725f0b8c671b6077db85fb6a218e023`.

```sh
binaric pkg search --index https://lpreimesberger.github.io/binaric-auth \
  --trust keys/catalog.bpub.json
```

## Build & test

```sh
binaric git init                 # one-time store init
binaric project import-dir lib   # import library sources
binaric project import-dir test  # import pure test wrappers

binaric project check            # 0 errors
binaric project test             # all pure tests pass
binaric project build --all      # builds both .bnr bundles

python3 test/oracle.py           # cross-check vs Python (temp store, no pollution)
```

## License

MIT — Copyright (c) 2026 Creative Artistic Technology Camp
