# Supranon v2.3.0 - Black-Box Adversarial Verification Kit

Zero-dependency, black-box adversarial test suite for **Supranon v2.3.0** (Unified 2-Tier + GlassRoom).
Contains **only public cryptographic pins, negative-control fixtures, and black-box verification harnesses** - no compiled binaries, no internal `app.custody` imports, and no private keys.

* **Authority Public Key SHA-256:** `465e04da52bde3ca4af40a97c527c519b44e5ba10d513e13b16f769f6ab443e3`
* **Live Proofs:** `https://supranon.com/proofs/v2.3/`

## Offline Verification (No Release Archives Required)

```bash
python3 verify_kit.py
python3 harnesses/01_release_envelope_ed25519.py
```

## Full Black-Box Suite Against Local v2.3.0 Distribution

1. `01_release_envelope_ed25519.py` - Pure-Python RFC 8032 Ed25519 verification + 1-bit sig/message tamper controls
2. `02_coldroom_single_bit_tamper.py` - ColdRoom verifier clean (0) vs. 1-bit RELEASE_SEAL.json flip (2)
3. `03_coldroom_unlisted_and_wrong_key.py` - ColdRoom verifier unlisted file injection (2) and wrong authority pin (2)
4. `04_receipt_v2_chain_tamper.py` - Native supranon-server verify chain on supranon.receipt.v2 (clean 0; sig/payload/pin/schema tamper 125)
5. `05_server_and_runner_fail_closed.py` - Native supranon-server & sz-runner-child fail-closed CLI exit taxonomy (125)
6. `06_ledger_v2_conserved_spend_invariants.py` - SQLite STRICT + CHECK constraints on conserved_spends lost-ACK lock, double-spend, tier2_escalations, budgets & audit errors
7. `07_bpf_lsm_27hook_elf_audit.py` - Pure-Python ELF64 / CO-RE .BTF audit confirming all 27 lsm/* hooks in supranon_lsm.bpf.o
8. `08_tier2_ipc_boundary_and_fail_closed.py` - tier2-delta-ipc.v1.json schema lock + live hostile AF_UNIX timeout/EOF/undeclared-field fail-closed checks
9. `09_desktop_glassroom_fail_closed_and_ui.py` - Win64/Linux core archive SHA256SUMS + server/desktop parity, embedded V2.3 UI marker & native supranon-desktop fail-closed exit 125 checks
