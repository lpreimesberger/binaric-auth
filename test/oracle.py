#!/usr/bin/env python3
"""Oracle cross-check for binaric-auth.

Uses a throwaway store (deleted on exit) and invokes `binaric` from PATH so the
project's .binaric/ is never touched.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LIB_DIR = os.path.join(HERE, "..", "lib")
BINARIC = os.environ.get("BINARIC", "binaric")

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name} {detail}")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


# ---------------------------------------------------------------------------
# Rust `Debug` result parsing (results=[...] on stderr, or JSON `results` list)
# ---------------------------------------------------------------------------

def parse_rust_string(s, i):
    assert s[i] == '"', s[i:i + 20]
    i += 1
    out = []
    while True:
        c = s[i]
        if c == '"':
            return "".join(out), i + 1
        if c == "\\":
            i += 1
            c = s[i]
            if c == "n":
                out.append("\n"); i += 1
            elif c == "r":
                out.append("\r"); i += 1
            elif c == "t":
                out.append("\t"); i += 1
            elif c == "0":
                out.append("\0"); i += 1
            elif c == "\\":
                out.append("\\"); i += 1
            elif c == '"':
                out.append('"'); i += 1
            elif c == "u":
                assert s[i + 1] == "{"
                j = s.index("}", i)
                out.append(chr(int(s[i + 2:j], 16)))
                i = j + 1
            else:
                out.append(c); i += 1
        else:
            out.append(c); i += 1


def parse_one(s):
    """Parse a single Rust Debug value string (no surrounding list)."""
    if s == "true" or s == "false":
        return s == "true"
    if s.startswith("Bool("):
        return s[5:-1] == "true"
    if s.startswith("I64("):
        return int(s[4:-1])
    if s.startswith("Bytes("):
        inner = s[6:-1].strip()
        if inner == "[]":
            return b""
        return bytes(int(x) for x in inner.strip("[]").split(",") if x.strip())
    if s.startswith("Str("):
        return parse_rust_string(s, 4)[0]
    raise ValueError("unrecognized result: " + s[:40])


def parse_results_line(stderr):
    """Parse the stderr `results=[...]` line into a list of plain values
    (capabilities are skipped)."""
    for line in stderr.splitlines():
        line = line.strip()
        if line.startswith("results=["):
            body = line[len("results=["):]
            if body.endswith("]"):
                body = body[:-1]
            vals = []
            i = 0
            n = len(body)
            while i < n:
                while i < n and body[i] in " ,":
                    i += 1
                if i >= n:
                    break
                if body.startswith("Cap(", i):
                    i = body.index(")", i) + 1
                elif body.startswith("Bool(", i):
                    j = body.index(")", i)
                    vals.append(body[i + 5:j] == "true")
                    i = j + 1
                elif body.startswith("I64(", i):
                    j = body.index(")", i)
                    vals.append(int(body[i + 4:j]))
                    i = j + 1
                elif body.startswith("Bytes(", i):
                    j = body.index(")", i)
                    inner = body[i + 6:j].strip()
                    vals.append(b"" if inner == "[]" else
                                bytes(int(x) for x in inner.strip("[]").split(",") if x.strip()))
                    i = j + 1
                elif body.startswith("Str(", i):
                    s, i = parse_rust_string(body, i + 4)
                    assert body[i] == ")"
                    vals.append(s)
                    i += 1
                else:
                    raise ValueError("unrecognized item: " + body[i:i + 30])
            return vals
    raise ValueError("no results line in stderr: " + stderr[:200])


def binaric_run(bundle, root, args, allow_crypto=False, fuel=None, extra=()):
    cmd = [BINARIC, "run", bundle, "--root", root]
    if fuel:
        cmd += ["--fuel", fuel]
    if allow_crypto:
        cmd.append("--allow-crypto")
    cmd += list(extra)
    cmd += args
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"binaric run failed ({root}): {p.stderr}")
    return parse_results_line(p.stderr)


class TempStore:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="binaric-auth-oracle-")
        self.store = os.path.join(self.dir, "store")
        subprocess.run([BINARIC, "git", "init", "--store", self.store],
                       capture_output=True, text=True, check=True, cwd=self.dir)

    def import_dir(self, d):
        subprocess.run([BINARIC, "project", "import-dir", d, "--store", self.store],
                       capture_output=True, text=True, check=True, cwd=self.dir)

    def put(self, path, name):
        subprocess.run([BINARIC, "store", "put", path, "--name", name, "--store", self.store],
                       capture_output=True, text=True, check=True, cwd=self.dir)

    def export(self, names, out):
        cmd = [BINARIC, "store", "export"] + names + ["-o", out, "--store", self.store]
        subprocess.run(cmd, capture_output=True, text=True, check=True, cwd=self.dir)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def main():
    ts = TempStore()
    try:
        ts.import_dir(LIB_DIR)

        pure_roots = ["base64url_encode", "base64url_decode", "bearer_token_parse",
                      "basic_auth_parse", "jwt_decode_parts", "jwt_signing_input",
                      "jwt_check_time"]
        pure_bundle = os.path.join(ts.dir, "pure.bnr")
        ts.export(pure_roots, pure_bundle)

        print("== base64url_encode / base64url_decode ==")
        test_base64url(pure_bundle, ts)

        print("== bearer_token_parse / basic_auth_parse ==")
        test_auth_headers(pure_bundle)

        print("== jwt_decode_parts / jwt_signing_input / jwt_check_time ==")
        test_jwt_pure(pure_bundle)

        print("== jwt_sign_hs256 / jwt_verify_hs256 ==")
        test_hs256(ts)
        test_hs256_python(ts)

        print("== jwt_sign_eddsa / jwt_verify_eddsa ==")
        test_eddsa(ts)

    finally:
        ts.close()

    print(f"\n{FAIL} failures, {PASS} checks passed")
    return 1 if FAIL else 0


def test_base64url(pure_bundle, ts):
    import random
    rng = random.Random(1234)
    samples = [b"", b"f", b"fo", b"foo", b"foobar", b"hello world",
               bytes(range(256)), bytes(range(255)) * 3,
               rng.randbytes(100), rng.randbytes(1000)]
    for data in samples:
        enc = binaric_run(pure_bundle, "base64url_encode", ["0x" + data.hex()])[0]
        check(f"encode {len(data)}B matches python", enc == b64u(data), f"{enc[:40]} vs {b64u(data)[:40]}")
        out = binaric_run(pure_bundle, "base64url_decode", [enc])
        check(f"decode roundtrip {len(data)}B", out[0] is True and out[1] == data)

    # strict rejection cases
    rejects = ["Zg=", "Zg==", "Zg===", "Zg+", "Zg/", "Z", "Z g", "Zg\n", "Zh", "Zm_",
               "Zg\t", "Z.g", "-_=", "+/=="]
    for s in rejects:
        out = binaric_run(pure_bundle, "base64url_decode", [s])
        check(f"reject non-strict {s!r}", out[0] is False, f"got {out}")

    # > 80 KiB round-trip (exercises chunked builder), generated in-wrapper
    # because a single hex arg exceeds the kernel's per-argument limit.
    test_big_roundtrip(ts)


def test_auth_headers(pure_bundle):
    # bearer
    cases = [
        ("Bearer abc123", (True, "abc123")),
        ("bearer abc", (True, "abc")),
        ("BEARER  token  ", (True, "token")),
        ("Bearer\tabc", (True, "abc")),
        ("Bearer abc\t", (True, "abc")),
        ("Bearer", (False, "")),
        ("Bearer ", (False, "")),
        ("Basic abc", (False, "")),
        ("Bearer a b", (False, "")),
        ("Bearer\tabc\t", (True, "abc")),
    ]
    for h, (exp_ok, exp_tok) in cases:
        out = binaric_run(pure_bundle, "bearer_token_parse", [h])
        check(f"bearer {h!r}", (out[0], out[1]) == (exp_ok, exp_tok), f"got {out}")

    # basic
    bcases = [
        ("Basic dXNlcjpwYXNz", (True, "user", "pass")),
        ("basic dXNlcjpwYXNz", (True, "user", "pass")),
        ("Basic dXNlcjpwYXNzOndpdGg6Y29sb25z", (True, "user", "pass:with:colons")),
        ("Basic dXNlcjo=", (True, "user", "")),
        ("Basic YTpi", (True, "a", "b")),
        ("Basic dXNlcg==", (False, "", "")),
        ("Basic dXNlcjpwYXNz extra", (False, "", "")),
        ("Basic !!!", (False, "", "")),
        ("Basic", (False, "", "")),
        ("Basic dXNlcg", (False, "", "")),  # "user" unpadded but no colon
    ]
    for h, exp in bcases:
        out = binaric_run(pure_bundle, "basic_auth_parse", [h])
        check(f"basic {h!r}", tuple(out) == exp, f"got {out}")


def test_jwt_pure(pure_bundle):
    header = '{"alg":"none"}'
    payload = '{"sub":"x"}'
    token = b64u(header.encode()) + "." + b64u(payload.encode()) + "." + b64u(b"sig")
    out = binaric_run(pure_bundle, "jwt_decode_parts", [token])
    check("jwt_decode_parts ok", out[0] is True and out[1] == header and out[2] == payload and out[3] == b"sig",
          f"got {out}")
    out = binaric_run(pure_bundle, "jwt_signing_input", [token])
    expect_si = (b64u(header.encode()) + "." + b64u(payload.encode())).encode()
    check("jwt_signing_input", out[0] is True and out[1] == expect_si, f"got {out}")

    for bad in ["a.b", "a.b.c.d", "..c", ".b.c", "a..c", "a.b.", "a b.c.d"]:
        out = binaric_run(pure_bundle, "jwt_decode_parts", [bad])
        check(f"jwt_decode_parts reject {bad!r}", out[0] is False, f"got {out}")

    # jwt_check_time: (now, nbf, has_nbf, exp, has_exp, leeway) -> bool
    T, F = "true", "false"
    tc = [
        (100, 100, T, 200, T, 0, True),     # now==nbf ok
        (200, 100, T, 200, T, 0, False),    # now==exp expired (strict)
        (195, 100, T, 200, T, 5, True),     # leeway keeps valid
        (205, 100, T, 200, T, 5, False),    # leeway exceeded
        (90, 100, T, 200, F, 10, True),     # nbf within leeway
        (89, 100, T, 200, F, 10, False),    # nbf outside leeway
        (100, 100, T, 200, T, -1, False),   # negative leeway rejected
        (2**63 - 1, 2**63 - 1, T, 2**63 - 1, T, 5, True),   # i64::MAX overflow
        (-(2**63), -(2**63), T, -(2**63), T, 5, True),       # i64::MIN
        (0, 0, F, 0, F, 0, True),           # no constraints
    ]
    for now, nbf, hnbf, exp, hexp, leeway, exp_res in tc:
        out = binaric_run(pure_bundle, "jwt_check_time",
                          [str(now), str(nbf), hnbf, str(exp), hexp, str(leeway)])
        check(f"jwt_check_time now={now} nbf={nbf} exp={exp} leeway={leeway}",
              out[0] is exp_res, f"got {out}")


# --- crypto wrappers -----------------------------------------------------------------

BIG_ROUNDTRIP = '''\
; Copyright (c) 2026 Creative Artistic Technology Camp
; SPDX-License-Identifier: MIT
(program [] () -> (bool str)
  (%cap (const i64 32768))
  (%fill (const i64 0))
  (%acc0 (const bytes #x""))
  (%n (const i64 100000))
  (%zero (const i64 0))
  (%one (const i64 1))
  (%seven (const i64 7))
  (%thirteen (const i64 13))
  (%ff (const i64 255))
  (%lim (const i64 32759))
  ((%cok %chunk0) (prim buf_new %cap %fill))
  ((%if %accf %chunkf %usedf)
    (theta ((%i i64 %zero) (%acc bytes %acc0) (%chunk buf %chunk0) (%used i64 %zero))
      (%more (prim lt %i %n))
      ((%inext %accnext %chunknext %usednext)
        (if %more
          (then
            (%mul (prim mul %i %seven))
            (%add (prim add %mul %thirteen))
            (%byte (prim bitand %add %ff))
            (%b (prim bytes_of_u8 %byte))
            (%need (prim lt %lim %used))
            ((%c1 %a1 %u1)
              (if %need
                (then
                  ((%nchunk %nacc) (call @flush_buf %chunk %used %acc))
                  (%uz (const i64 0))
                  (results %nchunk %nacc %uz))
                (else
                  (results %chunk %acc %used))))
            ((%c2 %wok) (prim buf_write %c1 %u1 %b))
            (%u2 (prim add %u1 %one))
            (%i2 (prim add %i %one))
            (results %i2 %a1 %c2 %u2))
          (else
            (results %i %acc %chunk %used))))
      (%cont (prim lt %inext %n))
      (results %cont %inext %accnext %chunknext %usednext)))
  (%data (call @flush_final %chunkf %usedf %accf))
  (%enc (call @base64url_encode %data))
  ((%dok %dec) (call @base64url_decode %enc))
  (%eq (prim bytes_eq %data %dec))
  (%res (prim and %dok %eq))
  (results %res %enc))
'''

HS256_WRAP = '''\
; Copyright (c) 2026 Creative Artistic Technology Camp
; SPDX-License-Identifier: MIT
(program [crypto] ((%rng (cap key_rng)) (%header str) (%payload str) (%tamper str)) -> ((cap key_rng) bool str bool str bool)
  ((%rng1 %made) (bedrock keygen_hmac_sha256 %rng))
  ((%sign_ok %token %verify_ok %payload_out %tamper_rejected)
    (match %made
      (arm 0 (%k)
        ((%k1 %sign_ok %token) (call @jwt_sign_hs256 %k %header %payload))
        ((%k2 %verify_ok %payload_out) (call @jwt_verify_hs256 %k1 %token))
        ((%pok %hdrj %payj %sig) (call @jwt_decode_parts %token))
        (%hdr_b (prim str_as_bytes %header))
        (%hdr_b64 (call @base64url_encode %hdr_b))
        (%tamper_b (prim str_as_bytes %tamper))
        (%tamper_b64 (call @base64url_encode %tamper_b))
        (%sig_b64 (call @base64url_encode %sig))
        (%dot (const str "."))
        (%p1 (prim str_concat %hdr_b64 %dot))
        (%p2 (prim str_concat %p1 %tamper_b64))
        (%p3 (prim str_concat %p2 %dot))
        (%tampered (prim str_concat %p3 %sig_b64))
        ((%k3 %tamper_valid %tamper_out) (call @jwt_verify_hs256 %k2 %tampered))
        (%tamper_rejected (prim not %tamper_valid))
        ((%dok %derr) (bedrock key_destroy_hmac_sha256/2 %k3))
        (results %sign_ok %token %verify_ok %payload_out %tamper_rejected))
      (arm 1 (%kerr)
        (%no (const bool false))
        (%empty (const str ""))
        (results %no %empty %no %empty %no))))
  (results %rng1 %sign_ok %token %verify_ok %payload_out %tamper_rejected))
'''

HS256_KS_WRAP = '''\
; Copyright (c) 2026 Creative Artistic Technology Camp
; SPDX-License-Identifier: MIT
(program [crypto] ((%ks (cap keystore)) (%header str) (%payload str)) -> ((cap keystore) bool str)
  (%slot (const str "hs256"))
  ((%ks1 %opened) (bedrock key_open_hmac_sha256 %ks %slot))
  ((%ok %token)
    (match %opened
      (arm 0 (%k)
        ((%k1 %sok %token) (call @jwt_sign_hs256 %k %header %payload))
        ((%rok %rerr) (bedrock key_release_hmac_sha256/2 %k1))
        (results %sok %token))
      (arm 1 (%kerr)
        (%no (const bool false))
        (%empty (const str ""))
        (results %no %empty))))
  (results %ks1 %ok %token))
'''

EDDSA_WRAP = '''\
; Copyright (c) 2026 Creative Artistic Technology Camp
; SPDX-License-Identifier: MIT
(program [crypto] ((%rng (cap key_rng)) (%payload str) (%tamper str)) -> ((cap key_rng) bool str bool str bool bytes)
  ((%rng1 %made) (bedrock keygen_ed25519 %rng))
  ((%sign_ok %token %verify_ok %payload_out %tamper_rejected %pubkey)
    (match %made
      (arm 0 (%k %pub)
        ((%k1 %sign_ok %token) (call @jwt_sign_eddsa %k %payload))
        ((%verify_ok %payload_out) (call @jwt_verify_eddsa %pub %token))
        ((%pok %hdrj %payj %sig) (call @jwt_decode_parts %token))
        (%hdr (const str "{\\"alg\\":\\"EdDSA\\",\\"typ\\":\\"JWT\\"}"))
        (%hdr_b (prim str_as_bytes %hdr))
        (%hdr_b64 (call @base64url_encode %hdr_b))
        (%tamper_b (prim str_as_bytes %tamper))
        (%tamper_b64 (call @base64url_encode %tamper_b))
        (%sig_b64 (call @base64url_encode %sig))
        (%dot (const str "."))
        (%p1 (prim str_concat %hdr_b64 %dot))
        (%p2 (prim str_concat %p1 %tamper_b64))
        (%p3 (prim str_concat %p2 %dot))
        (%tampered (prim str_concat %p3 %sig_b64))
        ((%tamper_valid %tamper_out) (call @jwt_verify_eddsa %pub %tampered))
        (%tamper_rejected (prim not %tamper_valid))
        ((%dok %derr) (bedrock key_destroy_ed25519/2 %k1))
        (results %sign_ok %token %verify_ok %payload_out %tamper_rejected %pub))
      (arm 1 (%kerr)
        (%no (const bool false))
        (%empty (const str ""))
        (%emptyb (const bytes #x""))
        (results %no %empty %no %empty %no %emptyb))))
  (results %rng1 %sign_ok %token %verify_ok %payload_out %tamper_rejected %pubkey))
'''


def test_big_roundtrip(ts):
    wrap_path = os.path.join(ts.dir, "big_roundtrip.sexpr")
    with open(wrap_path, "w") as f:
        f.write(BIG_ROUNDTRIP)
    ts.put(wrap_path, "big_roundtrip")
    bundle = os.path.join(ts.dir, "big_roundtrip.bnr")
    ts.export(["big_roundtrip"], bundle)
    pattern = bytes((i * 7 + 13) & 0xff for i in range(100000))
    out = binaric_run(bundle, "big_roundtrip", [], fuel="unlimited")
    ok, enc = out
    check("big 100000B roundtrip ok", ok is True)
    check("big encode matches python", enc == b64u(pattern), f"len={len(enc)}")


def test_hs256(ts):
    wrap_path = os.path.join(ts.dir, "hs256_wrap.sexpr")
    with open(wrap_path, "w") as f:
        f.write(HS256_WRAP)
    ts.put(wrap_path, "hs256_wrap")
    bundle = os.path.join(ts.dir, "hs256.bnr")
    ts.export(["hs256_wrap"], bundle)

    header = '{"alg":"HS256","typ":"JWT"}'
    payload = '{"sub":"alice","admin":false}'
    tamper = '{"sub":"mallory","admin":true}'
    out = binaric_run(bundle, "hs256_wrap", [header, payload, tamper], allow_crypto=True)
    sign_ok, token, verify_ok, payload_out, tamper_rejected = out
    check("hs256 sign ok", sign_ok is True)
    check("hs256 verify roundtrip", verify_ok is True and payload_out == payload, f"{payload_out}")
    check("hs256 tampered payload rejected", tamper_rejected is True)

    # decode and structure-check the token against Python
    parts = token.split(".")
    check("hs256 token has 3 parts", len(parts) == 3)
    if len(parts) == 3:
        hdr = json.loads(b64u_decode(parts[0]))
        pay = json.loads(b64u_decode(parts[1]))
        sig = b64u_decode(parts[2])
        check("hs256 header", hdr == {"alg": "HS256", "typ": "JWT"}, str(hdr))
        check("hs256 payload", pay == json.loads(payload), str(pay))
        check("hs256 signature is 32 bytes", len(sig) == 32, str(len(sig)))
        signing_input = (parts[0] + "." + parts[1]).encode()
        check("hs256 signing input well-formed", signing_input == b64u(header.encode()).encode() + b"." + b64u(payload.encode()).encode())


def test_hs256_python(ts):
    """Cross-check the HS256 HMAC-SHA256 signature directly against Python
    hmac.new(..., hashlib.sha256), by injecting a fixed key through the host
    key store (`--key-slot hs256=file://...` + key_open_hmac_sha256)."""
    key = bytes(range(32))
    keyfile = os.path.join(ts.dir, "hs256.key")
    with open(keyfile, "wb") as f:
        f.write(key)

    wrap_path = os.path.join(ts.dir, "hs256_ks_wrap.sexpr")
    with open(wrap_path, "w") as f:
        f.write(HS256_KS_WRAP)
    ts.put(wrap_path, "hs256_ks_wrap")
    bundle = os.path.join(ts.dir, "hs256_ks.bnr")
    ts.export(["hs256_ks_wrap"], bundle)

    header = '{"alg":"HS256","typ":"JWT"}'
    payload = '{"sub":"alice","admin":false}'
    out = binaric_run(bundle, "hs256_ks_wrap", [header, payload], allow_crypto=True,
                      extra=["--allow-keystore", "--key-slot", "hs256=file://" + keyfile])
    sign_ok, token = out
    check("hs256 keystore sign ok", sign_ok is True)
    parts = token.split(".")
    check("hs256 keystore token has 3 parts", len(parts) == 3)
    if len(parts) == 3:
        sig = b64u_decode(parts[2])
        signing_input = (parts[0] + "." + parts[1]).encode()
        expect = hmac.new(key, signing_input, hashlib.sha256).digest()
        check("hs256 signature matches python hmac.new(sha256)", sig == expect)


def test_eddsa(ts):
    wrap_path = os.path.join(ts.dir, "eddsa_wrap.sexpr")
    with open(wrap_path, "w") as f:
        f.write(EDDSA_WRAP)
    ts.put(wrap_path, "eddsa_wrap")
    bundle = os.path.join(ts.dir, "eddsa.bnr")
    ts.export(["eddsa_wrap"], bundle)

    payload = '{"sub":"alice"}'
    tamper = '{"sub":"mallory"}'
    out = binaric_run(bundle, "eddsa_wrap", [payload, tamper], allow_crypto=True)
    sign_ok, token, verify_ok, payload_out, tamper_rejected, pubkey = out
    check("eddsa sign ok", sign_ok is True)
    check("eddsa verify roundtrip", verify_ok is True and payload_out == payload, f"{payload_out}")
    check("eddsa tampered payload rejected", tamper_rejected is True)
    check("eddsa pubkey is 32 bytes", len(pubkey) == 32, str(len(pubkey)))

    parts = token.split(".")
    check("eddsa token has 3 parts", len(parts) == 3)
    if len(parts) == 3:
        hdr = json.loads(b64u_decode(parts[0]))
        pay = json.loads(b64u_decode(parts[1]))
        sig = b64u_decode(parts[2])
        check("eddsa header", hdr == {"alg": "EdDSA", "typ": "JWT"}, str(hdr))
        check("eddsa payload", pay == json.loads(payload), str(pay))
        check("eddsa signature is 64 bytes", len(sig) == 64, str(len(sig)))
        signing_input = (parts[0] + "." + parts[1]).encode()
        # True cross-check against Python: verify the Ed25519 signature
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(pubkey).verify(sig, signing_input)
            check("eddsa signature verified by Python", True)
        except Exception as e:
            check("eddsa signature verified by Python", False, repr(e))


if __name__ == "__main__":
    sys.exit(main())
