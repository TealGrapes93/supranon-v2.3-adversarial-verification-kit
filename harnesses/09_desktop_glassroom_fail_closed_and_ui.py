#!/usr/bin/env python3
"""Harness 09: Black-box supranon-desktop archive parity, embedded V2.3 UI & fail-closed exit 125."""
import argparse, hashlib, json, os, stat, subprocess, tarfile, tempfile, zipfile
from pathlib import Path

V23_MARKER = b"UNIFIED DYNAMIC CUSTODY / V2.3"
V22_MARKER = b"UNIFIED DYNAMIC CUSTODY / V2.2"


def parse_sums(raw: bytes) -> dict[str, str]:
    out = {}
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, name = line.split(None, 1)
        out[name.lstrip("./")] = digest.lower()
    return out


def verify_win64_archive(zpath: Path) -> tuple[dict[str, bool], bytes]:
    top = "supranon-core-v2.3.0-win64/"
    with zipfile.ZipFile(zpath, "r") as zf:
        sums = parse_sums(zf.read(top + "SHA256SUMS"))
        members = {n[len(top):]: zf.read(n) for n in zf.namelist() if n.startswith(top) and not n.endswith("/") and n != top + "SHA256SUMS"}
        sums_ok = set(sums.keys()) == set(members.keys()) and all(hashlib.sha256(members[k]).hexdigest() == v for k, v in sums.items())
        dsk = members.get("bin/supranon-desktop.exe", b"")
        srv_ok = "bin/supranon-server.exe" in members and len(members["bin/supranon-server.exe"]) > 0
        checks = {
            "win64_internal_sha256sums": sums_ok,
            "win64_has_server_and_desktop": srv_ok and len(dsk) > 0,
            "win64_desktop_v23_ui_marker": (V23_MARKER in dsk) and (V22_MARKER not in dsk),
        }
        return checks, dsk


def verify_linux_archive(tpath: Path) -> tuple[dict[str, bool], bytes]:
    top = "supranon-core-v2.3.0-linux-x86_64/"
    with tarfile.open(tpath, "r:gz") as tf:
        members = {}
        modes = {}
        sums_raw = b""
        for m in tf.getmembers():
            if not m.isfile() or not m.name.startswith(top):
                continue
            rel = m.name[len(top):]
            data = tf.extractfile(m).read()
            if rel == "SHA256SUMS":
                sums_raw = data
            else:
                members[rel] = data
                modes[rel] = m.mode
    sums = parse_sums(sums_raw)
    sums_ok = set(sums.keys()) == set(members.keys()) and all(hashlib.sha256(members[k]).hexdigest() == v for k, v in sums.items())
    dsk = members.get("bin/supranon-desktop", b"")
    bins_ok = all((b in members and len(members[b]) > 0 and (modes[b] & 0o111) != 0) for b in ("bin/supranon-server", "bin/supranon-desktop", "bin/sz-runner-child"))
    checks = {
        "linux_internal_sha256sums": sums_ok,
        "linux_has_server_desktop_runner_exec": bins_ok,
        "linux_desktop_v23_ui_marker": (V23_MARKER in dsk) and (V22_MARKER not in dsk),
    }
    return checks, dsk


def run_fail_closed(bin_path: Path, cfg_path: Path, payload: str, tmp: Path) -> tuple[int, str | None]:
    cfg_path.write_text(payload, encoding="utf-8")
    env = dict(os.environ)
    env["SUPRANON_OBSERVER_CONFIG"] = str(cfg_path)
    env["LOCALAPPDATA"] = str(tmp)
    env["XDG_STATE_HOME"] = str(tmp)
    c = subprocess.run([str(bin_path)], env=env, capture_output=True, text=True, timeout=15)
    try:
        err = json.loads(c.stderr.strip()).get("error")
    except Exception:
        err = None
    return c.returncode, err


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    args = p.parse_args()

    win_checks, win_dsk = verify_win64_archive(args.dist / "supranon-core-v2.3.0-win64.zip")
    lin_checks, lin_dsk = verify_linux_archive(args.dist / "supranon-core-v2.3.0-linux-x86_64.tar.gz")
    checks = {**win_checks, **lin_checks}

    with tempfile.TemporaryDirectory(prefix="supranon-v23-h09-") as td:
        tmp = Path(td)
        if os.name == "nt":
            native_bin = tmp / "supranon-desktop.exe"
            native_bin.write_bytes(win_dsk)
        else:
            native_bin = tmp / "supranon-desktop"
            native_bin.write_bytes(lin_dsk)
            native_bin.chmod(native_bin.stat().st_mode | stat.S_IXUSR)

        rc1, err1 = run_fail_closed(native_bin, tmp / "bad.json", "{not valid json", tmp)
        rc2, err2 = run_fail_closed(native_bin, tmp / "unk.json", json.dumps({"schema": "supranon.observer.v1", "rogue_field": True}), tmp)
        rc3, err3 = run_fail_closed(native_bin, tmp / "ver.json", json.dumps({"schema": "supranon.observer.v999", "repository": str(tmp), "observer_state": str(tmp / "st"), "sources": [], "policies": [], "evidence": []}), tmp)

        checks["desktop_malformed_json_exit_125"] = (rc1 == 125 and err1 == "JSON_INVALID_OR_DUPLICATE")
        checks["desktop_unknown_field_exit_125"] = (rc2 == 125 and isinstance(err2, str) and len(err2) > 0)
        checks["desktop_bad_schema_exit_125"] = (rc3 == 125 and isinstance(err3, str) and len(err3) > 0)

    passed = all(checks.values())
    print(json.dumps({
        "harness": "09_desktop_glassroom_fail_closed_and_ui",
        "passed": passed,
        "host_os": os.name,
        "observed_errors": [err1, err2, err3],
        "checks": checks,
    }, indent=2))
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
