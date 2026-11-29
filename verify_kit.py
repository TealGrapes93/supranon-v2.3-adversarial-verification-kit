#!/usr/bin/env python3
"""Zero-dependency offline integrity, RFC 8032 Ed25519 & OPSEC verifier for Supranon v2.3.0 kit."""
import hashlib, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FORBIDDEN_EXTS = frozenset({".exe", ".so", ".o", ".gz", ".tgz", ".zip", ".pem", ".seed", ".key", ".7z"})
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

def _inv(z: int) -> int: return pow(z, P - 2, P)

def _edwards_add(pt1, pt2):
    x1, y1, z1, t1 = pt1; x2, y2, z2, t2 = pt2
    a, b = ((y1 - x1) * (y2 - x2)) % P, ((y1 + x1) * (y2 + x2)) % P
    c, d = (2 * D * t1 * t2) % P, (2 * z1 * z2) % P
    e, f, g, h = (b - a) % P, (d - c) % P, (d + c) % P, (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)

def _scalar_mult(pt, s: int):
    acc, addend = (0, 1, 1, 0), pt
    while s > 0:
        if s & 1: acc = _edwards_add(acc, addend)
        addend = _edwards_add(addend, addend); s >>= 1
    return acc

def _decode_point(raw: bytes):
    if len(raw) != 32: raise ValueError("POINT_LEN")
    y, sign = int.from_bytes(raw, "little") & ((1 << 255) - 1), raw[31] >> 7
    if y >= P: raise ValueError("POINT_Y_RANGE")
    x2 = ((y * y - 1) * _inv((D * y * y + 1) % P)) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0: x = (x * SQRT_M1) % P
    if (x * x - x2) % P != 0: raise ValueError("POINT_NOT_ON_CURVE")
    if x == 0 and sign == 1: raise ValueError("POINT_NON_CANONICAL_ZERO")
    if (x & 1) != sign: x = P - x
    return (x, y, 1, (x * y) % P)

_BY = (4 * _inv(5)) % P
_BX2 = ((_BY * _BY - 1) * _inv((D * _BY * _BY + 1) % P)) % P
_BX = pow(_BX2, (P + 3) // 8, P)
if (_BX * _BX - _BX2) % P != 0: _BX = (_BX * SQRT_M1) % P
if _BX & 1: _BX = P - _BX
BASE_POINT = (_BX, _BY, 1, (_BX * _BY) % P)

def verify_ed25519(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64: return False
    try: a_pt, r_pt = _decode_point(pubkey), _decode_point(signature[:32])
    except ValueError: return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L: return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + pubkey + message).digest(), "little") % L
    x1, y1, z1, _ = _scalar_mult(BASE_POINT, s)
    x2, y2, z2, _ = _edwards_add(r_pt, _scalar_mult(a_pt, h))
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0

def sha256(path: Path) -> str: return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    pins = json.loads((ROOT / "RELEASE_PINS.json").read_text(encoding="utf-8"))
    manifest = json.loads((ROOT / "KIT_MANIFEST.json").read_text(encoding="utf-8"))
    pub_bytes = (ROOT / pins["authority_public_key_file"]).read_bytes()
    idx_bytes = (ROOT / pins["signed_index_file"]).read_bytes()
    sig_bytes = (ROOT / (pins["signed_index_file"] + ".sig")).read_bytes()
    pub_sha, idx_sha = hashlib.sha256(pub_bytes).hexdigest(), hashlib.sha256(idx_bytes).hexdigest()
    neg = json.loads((ROOT / "bundles/negative-control/NEGATIVE_CONTROL_RESULTS.json").read_text(encoding="utf-8"))
    all_files = [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]
    tracked_rel = {p.relative_to(ROOT).as_posix() for p in all_files if p.name not in ("KIT_MANIFEST.json", ".gitattributes")}
    checks = {
        "authority_pubkey_pin": pub_sha == pins["authority_public_key_sha256"],
        "signed_index_pin": idx_sha == pins["signed_index_sha256"],
        "ed25519_signature_valid": verify_ed25519(pub_bytes, idx_bytes, sig_bytes),
        "kit_manifest_complete": tracked_rel == set(manifest["files"].keys()),
        "kit_manifest_sha256": all((ROOT / k).is_file() and sha256(ROOT / k) == v for k, v in manifest["files"].items()),
        "negative_control_exits": [c["observed_exit"] for c in neg["controls"]] == [0, 2, 2, 2],
        "negative_control_index_pin": neg["signed_index_sha256"] == pins["signed_index_sha256"],
        "zero_internal_imports": not any(re.search(r"\b(from|import)\s+app\.custody\b", h.read_text(encoding="utf-8")) for h in sorted((ROOT / "harnesses").glob("*.py"))),
        "zero_forbidden_artifacts": not any(p.suffix.lower() in FORBIDDEN_EXTS for p in all_files),
    }
    passed = all(checks.values())
    print(json.dumps({"release": pins["release"], "passed": passed, "checks": checks, "authority_pubkey_sha256": pub_sha, "signed_index_sha256": idx_sha}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()