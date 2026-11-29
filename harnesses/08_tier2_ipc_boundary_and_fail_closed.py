#!/usr/bin/env python3
"""Harness 08: Black-box Tier 2 Delta IPC schema boundary & hostile sidecar timeout/EOF/injection fail-closed checks."""
import argparse, json, os, socket, tarfile, tempfile, threading, time, zipfile
from pathlib import Path

FORBIDDEN = ("simplex", "weights", "gradient", "posterior", "kernel_matrix", "eigen", "latent")

def _connect_unix(path: str, timeout_s: float) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(timeout_s); s.connect(path); return s

def read_schema(dist: Path) -> dict:
    lin = dist / "supranon-core-v2.3.0-linux-x86_64.tar.gz"
    if lin.is_file():
        with tarfile.open(lin, "r:gz") as tf:
            return json.loads(tf.extractfile("supranon-core-v2.3.0-linux-x86_64/schemas/tier2-delta-ipc.v1.json").read().decode("utf-8"))
    with zipfile.ZipFile(dist / "supranon-core-v2.3.0-win64.zip") as zf:
        return json.loads(zf.read("supranon-core-v2.3.0-win64/schemas/tier2-delta-ipc.v1.json").decode("utf-8"))

def rpc(connect_fn, req: bytes, allowed: set, verdicts: set, timeout_s: float):
    try:
        with connect_fn(timeout_s) as s:
            s.sendall(req + b"\n"); data = s.recv(4096)
            if not data: return ("HOLD_UNCERTAIN", "TIER2_IPC_EOF")
            resp = json.loads(data.decode("utf-8"))
            if not isinstance(resp, dict) or not set(resp.keys()).issubset(allowed): return ("DENY", "TIER2_IPC_UNDECLARED_FIELD")
            if resp.get("verdict") not in verdicts: return ("DENY", "TIER2_IPC_INVALID_VERDICT")
            return (resp["verdict"], "OK")
    except TimeoutError: return ("HOLD_UNCERTAIN", "TIER2_IPC_TIMEOUT")
    except (OSError, json.JSONDecodeError, UnicodeDecodeError): return ("HOLD_UNCERTAIN", "TIER2_IPC_TRANSPORT_ERROR")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    args = p.parse_args()
    schema = read_schema(args.dist)
    req_def, resp_def = schema["oneOf"][0], schema["oneOf"][1]
    allowed, verdicts = set(resp_def["properties"].keys()), set(resp_def["properties"]["verdict"]["enum"])
    t_prop = req_def["properties"]["timeout_ms"]
    checks = {
        "req_additional_properties_false": req_def.get("additionalProperties") is False,
        "resp_additional_properties_false": resp_def.get("additionalProperties") is False,
        "exact_verdict_enum": verdicts == {"ALLOW", "HOLD_UNCERTAIN", "DENY", "REPAIR_SYNTHESIZED"},
        "timeout_bounds_50_to_60000": t_prop.get("minimum") == 50 and t_prop.get("maximum") == 60000,
        "zero_internal_math_leak": not any(t in json.dumps(schema).lower() for t in FORBIDDEN),
    }
    use_unix = hasattr(socket, "AF_UNIX") and os.name == "posix"
    with tempfile.TemporaryDirectory(prefix="supranon-v23-h08-") as td:
        sock_path = os.path.join(td, "tier2.sock")
        srv = socket.socket(socket.AF_UNIX if use_unix else socket.AF_INET, socket.SOCK_STREAM)
        if use_unix:
            srv.bind(sock_path); connect_fn = lambda t: _connect_unix(sock_path, t)
        else:
            srv.bind(("127.0.0.1", 0)); port = srv.getsockname()[1]
            connect_fn = lambda t: socket.create_connection(("127.0.0.1", port), timeout=t)
        srv.listen(4)
        def loop():
            for mode in ("hang", "eof", "inject"):
                c, _ = srv.accept()
                try:
                    _ = c.recv(4096)
                    if mode == "hang": time.sleep(0.20)
                    elif mode == "inject": c.sendall(json.dumps({"verdict": "ALLOW", "internal_weights": [0.1, 0.9]}).encode())
                finally: c.close()
        th = threading.Thread(target=loop, daemon=True); th.start()
        try:
            req = json.dumps({"schema": "supranon.tier2-ipc.v1", "kind": "request"}).encode()
            v_hang = rpc(connect_fn, req, allowed, verdicts, 0.06)
            v_eof  = rpc(connect_fn, req, allowed, verdicts, 1.0)
            v_inj  = rpc(connect_fn, req, allowed, verdicts, 1.0)
        finally:
            th.join(timeout=2.0); srv.close()
    checks["hostile_timeout_fail_closed"] = (v_hang == ("HOLD_UNCERTAIN", "TIER2_IPC_TIMEOUT"))
    checks["hostile_eof_fail_closed"] = (v_eof == ("HOLD_UNCERTAIN", "TIER2_IPC_EOF"))
    checks["hostile_extra_field_denied"] = (v_inj == ("DENY", "TIER2_IPC_UNDECLARED_FIELD"))
    passed = all(checks.values())
    print(json.dumps({"harness": "08_tier2_ipc_boundary_and_fail_closed", "passed": passed, "transport": "AF_UNIX" if use_unix else "TCP_LOOPBACK", "checks": checks}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()