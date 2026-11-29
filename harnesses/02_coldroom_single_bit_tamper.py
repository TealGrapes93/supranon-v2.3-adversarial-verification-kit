#!/usr/bin/env python3
"""Harness 02: Black-box ColdRoom-Verifier single-bit tamper control on RELEASE_SEAL.json (clean=0, flipped=2)."""
import argparse, json, os, subprocess, sys, tempfile, zipfile
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    p.add_argument("--authority-sha256", required=True)
    args = p.parse_args()
    seal = args.dist / "RELEASE_SEAL.json"
    orig, st = seal.read_bytes(), seal.stat()
    with tempfile.TemporaryDirectory(prefix="supranon-v23-h02-") as td:
        tmp = Path(td)
        with zipfile.ZipFile(args.dist / "Supranon-v2.3.0-ColdRoom-Verifier.zip") as zf:
            vr = tmp / "verify_release.py"
            vr.write_bytes(zf.read("Supranon-v2.3.0-ColdRoom-Verifier/verify_release.py"))
        def invoke():
            c = subprocess.run([sys.executable, "-I", "-B", "-S", str(vr), "--dist", str(args.dist), "--authority-sha256", args.authority_sha256], capture_output=True, text=True, cwd=tmp, timeout=300)
            return c.returncode, json.loads(c.stdout)
        try:
            rc_clean, ev_clean = invoke()
            buf = bytearray(orig); buf[len(buf) // 2] ^= 1
            seal.write_bytes(buf)
            rc_tamper, ev_tamper = invoke()
        finally:
            seal.write_bytes(orig)
            os.utime(seal, ns=(st.st_atime_ns, st.st_mtime_ns))
    passed = (rc_clean == 0 and ev_clean.get("passed") is True and rc_tamper == 2 and "SHA256_MISMATCH:RELEASE_SEAL.json" in ev_tamper.get("errors", []))
    print(json.dumps({"harness": "02_coldroom_single_bit_tamper", "passed": passed, "clean_exit": rc_clean, "tamper_exit": rc_tamper}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()