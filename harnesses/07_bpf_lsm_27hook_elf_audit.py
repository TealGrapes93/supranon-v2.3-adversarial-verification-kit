#!/usr/bin/env python3
"""Harness 07: Pure-Python ELF64 & CO-RE BTF audit of packaged 27-hook supranon_lsm.bpf.o."""
import argparse, json, struct, tarfile
from pathlib import Path

EXPECTED_27 = frozenset({
    "lsm/file_open", "lsm/file_permission", "lsm/file_truncate", "lsm/mmap_file",
    "lsm/bprm_check_security", "lsm/inode_unlink", "lsm/inode_create", "lsm/inode_mkdir",
    "lsm/inode_rmdir", "lsm/inode_setattr", "lsm/inode_setxattr", "lsm/inode_removexattr",
    "lsm/inode_rename", "lsm/path_rename", "lsm/inode_mknod", "lsm/inode_symlink",
    "lsm/inode_link", "lsm/file_receive", "lsm/ptrace_access_check", "lsm/socket_create",
    "lsm/socket_connect", "lsm/socket_sendmsg", "lsm/socket_bind", "lsm/socket_listen",
    "lsm/socket_accept", "lsm/unix_stream_connect", "lsm/unix_may_send",
})

def parse_elf64(blob: bytes):
    if blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1: raise ValueError("NOT_ELF64_LE")
    e_machine = struct.unpack_from("<H", blob, 18)[0]
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    secs = [struct.unpack_from("<IIQQQQ", blob, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    _, _, _, _, so, ss = secs[e_shstrndx]; strtab = blob[so:so + ss]
    out = {}
    for sn, _, _, _, off, sz in secs:
        out[strtab[sn:strtab.find(b"\x00", sn)].decode("ascii", errors="replace")] = blob[off:off + sz]
    return e_machine, out

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    args = p.parse_args()
    with tarfile.open(args.dist / "supranon-core-v2.3.0-linux-x86_64.tar.gz", "r:gz") as tf:
        blob = tf.extractfile("supranon-core-v2.3.0-linux-x86_64/bpf/supranon_lsm.bpf.o").read()
    e_machine, secs = parse_elf64(blob)
    hooks = frozenset(k for k in secs if k.startswith("lsm/"))
    checks = {
        "elf_machine_em_bpf_247": e_machine == 247,
        "has_btf_core": len(secs.get(".BTF", b"")) > 0,
        "has_btf_ext": len(secs.get(".BTF.ext", b"")) > 0,
        "gpl_license": secs.get("license", b"").rstrip(b"\x00") == b"GPL",
        "exact_27_lsm_hooks": hooks == EXPECTED_27,
    }
    passed = all(checks.values())
    print(json.dumps({"harness": "07_bpf_lsm_27hook_elf_audit", "passed": passed, "hook_count": len(hooks), "checks": checks}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()