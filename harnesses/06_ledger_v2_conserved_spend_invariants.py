#!/usr/bin/env python3
"""Harness 06: Adversarial SQLite STRICT constraint suite against packaged v2.3 ledger-v2.sql."""
import argparse, json, sqlite3, tarfile, zipfile
from pathlib import Path

def read_sql(dist: Path) -> str:
    lin = dist / "supranon-core-v2.3.0-linux-x86_64.tar.gz"
    if lin.is_file():
        with tarfile.open(lin, "r:gz") as tf:
            return tf.extractfile("supranon-core-v2.3.0-linux-x86_64/schemas/ledger-v2.sql").read().decode("utf-8")
    with zipfile.ZipFile(dist / "supranon-core-v2.3.0-win64.zip") as zf:
        return zf.read("supranon-core-v2.3.0-win64/schemas/ledger-v2.sql").decode("utf-8")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dist", type=Path, required=True)
    args = p.parse_args()
    conn = sqlite3.connect(":memory:")
    conn.executescript(read_sql(args.dist))
    user_ver = conn.execute("PRAGMA user_version").fetchone()[0]
    b32, b64 = (lambda n: bytes([n]) * 32), (lambda n: bytes([n]) * 64)
    conn.execute("INSERT INTO authority VALUES (1,'led-1','auth-1',?,?,'k1',1,100,1,?,?)", (b32(1), b32(2), b32(3), b32(4)))
    for seq in (1, 2, 3):
        conn.execute("INSERT INTO receipts VALUES (?,?,?,?,'k1',?)", (seq, b32(seq), b"{}", b32(10 + seq), b64(seq)))
    conn.execute("INSERT INTO budgets VALUES ('enforce',?,'pol','writes',?,0,1000,5,0,0)", (b32(20), b32(21)))
    conn.execute("INSERT INTO attempts VALUES (?,?,?,?,'enforce','ALLOW','ALLOW',NULL,1,'complete')", (b32(30), b32(31), b32(32), b32(2)))
    conn.commit()
    def must_reject(stmt: str, params: tuple) -> bool:
        try:
            conn.execute(stmt, params); conn.rollback(); return False
        except sqlite3.IntegrityError:
            conn.rollback(); return True
    checks = {
        "schema_user_version_2": user_ver == 2,
        "reject_unlocked_retained_indeterminate": must_reject("INSERT INTO conserved_spends VALUES ('s1',?,?,?,'l1','RETAINED_INDETERMINATE',0,500,1,2,200)", (b32(30), b32(32), b32(4))),
        "reject_locked_committed": must_reject("INSERT INTO conserved_spends VALUES ('s2',?,?,?,'l1','COMMITTED',1,500,1,2,200)", (b32(30), b32(32), b32(4))),
        "reject_committed_without_terminal_receipt": must_reject("INSERT INTO conserved_spends VALUES ('s3',?,?,?,'l1','COMMITTED',0,500,1,NULL,200)", (b32(30), b32(32), b32(4))),
        "reject_tier2_hold_without_reason": must_reject("INSERT INTO tier2_escalations VALUES ('e1',?,?,'owner_sql','HOLD_UNCERTAIN',1,?,NULL,1,200)", (b32(30), b32(32), b32(40))),
        "reject_budget_overspend": must_reject("UPDATE budgets SET spent_units=6 WHERE ledger_mode='enforce' AND budget_key=?", (b32(20),)),
        "reject_audit_error_downgrade": must_reject("INSERT INTO attempts VALUES (?,?,?,?,'audit','DENY','WOULD_DENY',NULL,1,'error')", (b32(39), b32(31), b32(32), b32(2))),
    }
    conn.execute("INSERT INTO conserved_spends VALUES ('sp-1',?,?,?,'lease-1','RESERVED',0,500,1,NULL,200)", (b32(30), b32(32), b32(4)))
    conn.commit()
    checks["reject_double_spend_same_attempt"] = must_reject("INSERT INTO conserved_spends VALUES ('sp-dup',?,?,?,'lease-2','RESERVED',0,500,1,NULL,201)", (b32(30), b32(32), b32(4)))
    conn.execute("UPDATE conserved_spends SET state='RETAINED_INDETERMINATE', lost_ack_locked=1, terminal_receipt_seq=2, updated_utc_ns=205 WHERE spend_id='sp-1'")
    conn.execute("INSERT INTO reconciliations VALUES ('rec-1','sp-1',2,?,'CONFIRMED_COMMIT',3,210)", (b32(50),))
    conn.execute("UPDATE conserved_spends SET state='RECONCILED', lost_ack_locked=0, terminal_receipt_seq=3, updated_utc_ns=215 WHERE spend_id='sp-1'")
    conn.commit()
    checks["valid_lost_ack_reconciliation_lifecycle"] = conn.execute("SELECT state, lost_ack_locked FROM conserved_spends WHERE spend_id='sp-1'").fetchone() == ("RECONCILED", 0)
    passed = all(checks.values())
    print(json.dumps({"harness": "06_ledger_v2_conserved_spend_invariants", "passed": passed, "checks": checks}, indent=2))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()