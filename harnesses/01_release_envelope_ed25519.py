#!/usr/bin/env python3
"""Harness 01: Offline RFC 8032 Ed25519 verification of v2.3.0 signed release envelope + 1-bit tamper controls."""
import hashlib, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verify_kit import verify_ed25519

def main():
    pins = json.loads((ROOT / "RELEASE_PINS.json").read_text(encoding="utf-8"))
    pub = (ROOT / pins["authority_public_key_file"]).read_bytes()
    idx = (ROOT / pins["signed_index_file"]).read_bytes()
    sig = (ROOT / (pins["signed_index_file"] + ".sig")).read_bytes()
    clean_ok = verify_ed25519(pub, idx, sig)
    bad_sig = bytearray(sig); bad_sig[len(bad_sig) // 2] ^= 1
    bad_idx = bytearray(idx); bad_idx[len(bad_idx) // 2] ^= 1
    sig_rej = not verify_ed25519(pub, idx, bytes(bad_sig))
    msg_rej = not verify_ed25519(pub, bytes(bad_idx), sig)
    parsed = json.loads(idx.decode("utf-8"))
    passed = all([
        clean_ok, sig_rej, msg_rej,
        hashlib.sha256(pub).hexdigest() == pins["authority_public_key_sha256"],
        hashlib.sha256(idx).hexdigest() == pins["signed_index_sha256"],
        parsed.get("schema") == "supranon.signed-release.v1" and parsed.get("version") == "2.3.0",
    ])
    print(json.dumps({"harness": "01_release_envelope_ed25519", "passed": passed, "clean_ok": clean_ok, "sig_tamper_rejected": sig_rej, "msg_tamper_rejected": msg_rej, "signed_files": len(parsed.get("files", []))}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()