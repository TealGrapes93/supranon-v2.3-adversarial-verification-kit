#!/usr/bin/env python3
"""Harness 04: Black-box native supranon-server verify chain against v2.3 receipt.v2 chain & 1-bit tamper controls."""
import argparse, copy, hashlib, json, os, stat, subprocess, tarfile, tempfile, zipfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def extract_server(dist: Path, tmp: Path) -> Path:
    if os.name == "nt":
        with zipfile.ZipFile(dist / "supranon-core-v2.3.0-win64.zip") as zf:
            out = tmp / "supranon-server.exe"
            out.write_bytes(zf.read("supranon-core-v2.3.0-win64/bin/supranon-server.exe"))
            return out
    with tarfile.open(dist / "supranon-core-v2.3.0-linux-x86_64.tar.gz", "r:gz") as tf:
        out = tmp / "supranon-server"
        out.write_bytes(tf.extractfile("supranon-core-v2.3.0-linux-x86_64/bin/supranon-server").read())
        out.chmod(out.stat().st_mode | stat.S_IXUSR)
        return out

def flip_bit(h: str) -> str:
    b = bytearray(bytes.fromhex(h)); b[len(b) // 2] ^= 1; return b.hex()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    p.add_argument("--chain", type=Path, default=ROOT / "bundles/public-chain/qualification-v2-chain.json")
    args = p.parse_args()
    chain = json.loads(args.chain.read_text(encoding="utf-8"))
    pub_sha = hashlib.sha256(bytes.fromhex(chain["public_key"])).hexdigest()
    with tempfile.TemporaryDirectory(prefix="supranon-v23-h04-") as td:
        tmp = Path(td); srv = extract_server(args.dist, tmp)
        def run_v(doc: dict, pin: str):
            f = tmp / "chain_case.json"; f.write_text(json.dumps(doc), encoding="utf-8")
            c = subprocess.run([str(srv), "verify", "chain", str(f), pin], capture_output=True, text=True, timeout=30)
            return c.returncode, c.stdout.strip(), c.stderr.strip()
        rc_clean, out_clean, _ = run_v(chain, pub_sha)
        clean_ev = json.loads(out_clean) if rc_clean == 0 else {}
        bad_sig = copy.deepcopy(chain); bad_sig["records"][2]["signature"] = flip_bit(bad_sig["records"][2]["signature"])
        rc_sig, _, err_sig = run_v(bad_sig, pub_sha)
        bad_pay = copy.deepcopy(chain); bad_pay["records"][1]["payload"] = flip_bit(bad_pay["records"][1]["payload"])
        rc_pay, _, err_pay = run_v(bad_pay, pub_sha)
        wrong_pin = ("0" if pub_sha[0] != "0" else "1") + pub_sha[1:]
        rc_pin, _, err_pin = run_v(chain, wrong_pin)
        bad_schema = copy.deepcopy(chain)
        r0 = json.loads(bytes.fromhex(bad_schema["records"][0]["payload"]).decode("utf-8"))
        r0["schema"] = "supranon.receipt.v99"
        bad_schema["records"][0]["payload"] = json.dumps(r0, sort_keys=True, separators=(",", ":")).encode("utf-8").hex()
        rc_schema, _, err_schema = run_v(bad_schema, pub_sha)
    passed = (rc_clean == 0 and clean_ev.get("verified") is True and clean_ev.get("receipts") == len(chain["records"]) and rc_sig == 125 and rc_pay == 125 and rc_pin == 125 and rc_schema == 125)
    print(json.dumps({"harness": "04_receipt_v2_chain_tamper", "passed": passed, "clean": clean_ev, "exits": [rc_clean, rc_sig, rc_pay, rc_pin, rc_schema], "errors": [err_sig, err_pay, err_pin, err_schema]}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()