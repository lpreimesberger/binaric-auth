# Feedback: compiler / skill friction

Notes recorded while building `binaric-auth` against the Binaric compiler
(`binaric 0.1+12`, `git commit 10298bf`) and the `binaric` skill (SKILL.md).

## 1. HS256 vs Python `hmac.new` — RESOLVED by the key store

The original task asked the oracle to verify that generated HS256 tokens match
`Python hmac.new(key, msg, hashlib.sha256)`. The compiler/skill first checked
(`0.1+12`, commit `10298bf`) only exposed `keygen_hmac_sha256`, which returns
`(cap key:hmac_sha256)` with **no key bytes** and no way to import a raw HMAC
key, so a direct Python cross-check was impossible.

A reload picked up `0.1+DEV` (commit `f534b9c`), which adds a **key store**:
`key_open_hmac_sha256(cap keystore, slot str)` opens a host-configured named
slot, and `--key-slot <name>=<uri>` with `file://<path>` reads raw/hex key bytes
of the exact length (32 B for `hmac_sha256`). This closes the gap completely:
`test/oracle.py` now injects a fixed 32-byte key via
`--allow-keystore --key-slot hs256=file://...`, signs with it through
`jwt_sign_hs256`, and asserts the decoded signature equals
`hmac.new(key, signing_input, hashlib.sha256).digest()`. The check passes.

(EdDSA was already cross-checkable: `keygen_ed25519` / `key_open_ed25519`
return the public key bytes, which Python's `Ed25519PublicKey.verify` accepts.)

## 2. Compiler syntax friction (all discovered via rejection messages)

- **Multi-output regions must be destructured.** Binding a 2+ output
  `if`/`gamma`/`theta`/`match` with `(%x (if ...))` fails with
  `statement binds 1 output(s), but expression produces N`. Must write
  `((%a %b) (if ...))`. This applies to the *outer* binding of every nested
  region, including the final `(results ...)` of a program.
- **Single-output destructuring `((%x) expr)` is invalid.** Use `(%x expr)`.
  The error (`expected '(', found Atom("%x")`) was not obvious.
- **Nested expressions in value position are rejected.** `(prim not (prim lt a b))`
  must be split into two `%var`-bound statements. The error
  (`expressions cannot be nested in value position — bind to a %var first`)
  is clear but easy to hit when translating from a host language.
- **`select` argument order** is `(select %cond %then %else)` (verified
  empirically; not stated explicitly in the skill prose).
- **A dead `buf_freeze` result makes the checker report the buf unconsumed.**
  `(%fr (prim buf_freeze %b))` followed by nothing that uses `%fr` reports
  `unconsumed linear value (buf) of call`. The frozen bytes must actually be
  consumed (sliced/concat'd/returned).
- **Paren counting for `theta` single-output binding** is error-prone:
  `(%v (theta ...))` needs the `(results %cont %state)` line to close *three*
  parens (results, theta, and the `%v` statement), while a program-level
  `(results ...)` closes only two. Multi-line diffs make this easy to get wrong
  by one `)` in either direction; the parser reports it as a confusing
  `expected ')', found LParen` or `unexpected trailing token RParen`.

## 3. CLI / host friction

- **`binaric store run --fuel` now works** (resolved in `0.1+DEV`, `f534b9c`).
  The original build rejected `--fuel` (it was forwarded as a program arg and
  errored with `program expects N argument(s)`). On reload, `store run
  <name> --fuel unlimited <args>` is accepted. Large inputs still hit the
  default 10,000-step budget unless `--fuel unlimited` is passed.
- **Single CLI argument size is limited by `MAX_ARG_STRLEN` (~128 KiB),** so an
  `0x...` hex argument for an `> 80 KiB` payload fails with `OSError: E2BIG
  (Argument list too long)`. Workaround: generate the large payload inside a
  pure wrapper graph (chunked `buf_new`/`bytes_concat` builder) instead of
  passing it as an argument.

## 4. What worked well

- `binaric project import-dir lib` resolved the whole 28-file call DAG
  bottom-up without manual ordering.
- `binaric project check`, `binaric project test`, and `binaric project build
  --all` were straightforward once the graphs type-checked; `bundle inspect`
  cleanly reports root counts, effects (`0` pure / `128` = crypto), and entry
  caps.
- The rejection payload `{reason, legal_ops, legal_sources}` and the
  `check --graph-json` output were useful for localizing errors.
