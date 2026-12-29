import csv
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from hashaudit.audit import audit_rows, read_rows
from hashaudit.cli import main
from hashaudit.policy import DEFAULT_POLICY

NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)
GOOD = "$2b$12$" + "a" * 53


def rows(*pairs):
    return [{"username": u, "password": h, "last_login": d} for u, h, d in pairs]


def test_shared_unsalted_hash_forces_reset_for_whole_group():
    h = hashlib.sha1(b"Welcome123").hexdigest()
    r = audit_rows(rows(("a", h, ""), ("b", h, ""), ("c", GOOD, "")), DEFAULT_POLICY, now=NOW)
    assert len(r.shared_groups) == 1 and r.shared_groups[0]["size"] == 2
    acts = {a.user: a.action for a in r.accounts}
    assert acts == {"a": "force-reset", "b": "force-reset", "c": "none"}


def test_identical_salted_hash_is_high_not_critical():
    r = audit_rows(rows(("a", GOOD, ""), ("b", GOOD, "")), DEFAULT_POLICY, now=NOW)
    assert r.shared_groups[0]["code"] == "HA31"
    assert {a.severity for a in r.accounts} == {"high"}


def test_idle_weak_account_needs_reset_not_rehash():
    md5 = hashlib.md5(b"x").hexdigest()
    r = audit_rows(rows(("old", md5, "2023-01-01T00:00:00Z"), ("new", hashlib.md5(b"y").hexdigest(), "2026-12-20")), DEFAULT_POLICY, stale_days=180, now=NOW)
    acts = {a.user: a.action for a in r.accounts}
    assert acts == {"old": "force-reset", "new": "rehash-on-login"}


def test_column_autodetect_and_override(tmp_path):
    p = tmp_path / "u.csv"
    p.write_text("login;secret\nalice;" + GOOD + "\n", encoding="utf-8")
    r = audit_rows(read_rows(p), DEFAULT_POLICY, hash_col="secret")
    assert r.accounts[0].user == "alice" and r.accounts[0].severity == "ok"


def test_jsonl_input_and_epoch_login(tmp_path):
    p = tmp_path / "u.jsonl"
    p.write_text(json.dumps({"id": 1, "encrypted_password": GOOD, "last_sign_in_at": 1766534400}) + "\n")
    r = audit_rows(read_rows(p), DEFAULT_POLICY, now=NOW)
    assert r.accounts[0].last_login.year == 2025


def test_reports_never_contain_hash_values(tmp_path):
    secret = hashlib.sha1(b"Welcome123").hexdigest()
    p = tmp_path / "u.csv"
    with open(p, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "password_hash"])
        w.writerows([["a", secret], ["b", secret], ["c", "Summer2024!"]])
    out = tmp_path / "o"
    code = main([str(p), "--json", f"{out}.json", "--md", f"{out}.md", "--plan", f"{out}.csv"])
    assert code == 1
    for ext in ("json", "md", "csv"):
        text = Path(f"{out}.{ext}").read_text()
        assert secret not in text and "Summer2024!" not in text


def test_exit_codes(tmp_path):
    p = tmp_path / "u.csv"
    p.write_text("id,password_hash\na," + GOOD + "\nb,$2b$08$" + "a" * 53 + "\n")
    assert main([str(p)]) == 0                       # medium < default high
    assert main([str(p), "--fail-on", "medium"]) == 1
    assert main([str(tmp_path / "missing.csv")]) == 2
    bad = tmp_path / "b.csv"
    bad.write_text("id,name\n1,x\n")
    assert main([str(bad)]) == 2


def test_example_export_end_to_end(tmp_path):
    root = Path(__file__).resolve().parents[1]
    out = tmp_path / "users.csv"
    subprocess.run([sys.executable, str(root / "examples" / "make_export.py"), str(out)], check=True)
    r = audit_rows(read_rows(out), DEFAULT_POLICY, now=NOW)
    counts = r.counts()
    assert counts["accounts"] == 116
    assert counts["by_severity"]["ok"] == 78
    assert {g["size"] for g in r.shared_groups} == {5, 2}
