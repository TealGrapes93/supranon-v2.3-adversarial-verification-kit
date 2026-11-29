#!/usr/bin/env python3
"""Harness 05: Black-box fail-closed CLI exit taxonomy (125) on native supranon-server & sz-runner-child."""
import argparse, json, os, stat, subprocess, tarfile, tempfile, zipfile
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="supranon-v23-h05-") as td:
        tmp, runner = Path(td), None
        if os.name == "nt":
            with zipfile.ZipFile(args.dist / "supranon-core-v2.3.0-win64.zip") as zf:
                srv = tmp / "supranon-server.exe"
                srv.write_bytes(zf.read("supranon-core-v2.3.0-win64/bin/supranon-server.exe"))
        else:
            with tarfile.open(args.dist / "supranon-core-v2.3.0-linux-x86_64.tar.gz", "r:gz") as tf:
                srv = tmp / "supranon-server"
                srv.write_bytes(tf.extractfile("supranon-core-v2.3.0-linux-x86_64/bin/supranon-server").read())
                srv.chmod(srv.stat().st_mode | stat.S_IXUSR)
                runner = tmp / "sz-runner-child"
                runner.write_bytes(tf.extractfile("supranon-core-v2.3.0-linux-x86_64/bin/sz-runner-child").read())
                runner.chmod(runner.stat().st_mode | stat.S_IXUSR)
        def probe(cmd):
            c = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            try: err = json.loads(c.stderr.strip()).get("error")
            except Exception: err = None
            return c.returncode, err
        cases = {
            "unknown_flag": probe([str(srv), "--unknown-flag"]),
            "missing_config": probe([str(srv)]),
            "verify_bad_argc": probe([str(srv), "verify", "chain"]),
            "verify_bad_kind": probe([str(srv), "verify", "bogus", str(tmp / "none"), "00" * 32]),
        }
        expected = {"unknown_flag": (125, "CLI_ARGUMENT"), "missing_config": (125, "CONFIG_REQUIRED"), "verify_bad_argc": (125, "VERIFY_ARGUMENTS"), "verify_bad_kind": (125, "VERIFY_KIND")}
        checks = {k: (cases[k] == expected[k]) for k in expected}
        if runner is not None:
            rc_r, _ = probe([str(runner)])
            cases["runner_no_args"] = (rc_r, None)
            checks["runner_no_args"] = (rc_r == 125)
    passed = all(checks.values())
    print(json.dumps({"harness": "05_server_and_runner_fail_closed", "passed": passed, "checks": checks}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()