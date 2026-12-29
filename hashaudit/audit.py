"""Read a user-table export and audit every row."""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .formats import HashInfo, identify
from .policy import SEVERITY_ORDER, Finding, assess, worst

ID_COLUMNS = ("id", "user_id", "userid", "uid", "username", "user", "login", "email")
HASH_COLUMNS = ("password_hash", "password", "passwd", "hash", "pwd_hash", "encrypted_password", "pass")
LOGIN_COLUMNS = ("last_login", "last_login_at", "lastlogin", "last_seen", "last_sign_in_at")


@dataclass
class Account:
    user: str
    info: HashInfo
    findings: list[Finding]
    fingerprint: str
    last_login: datetime | None = None

    @property
    def severity(self) -> str:
        sev = "ok"
        for f in self.findings:
            sev = worst(sev, f.severity)
        return sev

    @property
    def action(self) -> str:
        order = {"none": 0, "review": 1, "rehash-on-login": 2, "force-reset": 3}
        return max((f.action for f in self.findings), key=order.get, default="none")


@dataclass
class AuditResult:
    accounts: list[Account]
    shared_groups: list[dict] = field(default_factory=list)
    skipped_rows: int = 0

    def counts(self) -> dict:
        return {
            "accounts": len(self.accounts),
            "by_severity": dict(Counter(a.severity for a in self.accounts)),
            "by_scheme": dict(Counter(a.info.scheme for a in self.accounts)),
            "by_action": dict(Counter(a.action for a in self.accounts)),
            "shared_groups": len(self.shared_groups),
            "skipped_rows": self.skipped_rows,
        }

    def worst(self) -> str:
        sev = "ok"
        for a in self.accounts:
            sev = worst(sev, a.severity)
        return sev


def fingerprint(value: str) -> str:
    """Short stable id for a hash so reports can group without printing it."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:10]


def _pick(columns: list[str], wanted: tuple[str, ...], override: str | None) -> str | None:
    if override:
        if override not in columns:
            raise ValueError(f"column {override!r} not found; have {', '.join(columns)}")
        return override
    lower = {c.lower().strip(): c for c in columns}
    for w in wanted:
        if w in lower:
            return lower[w]
    return None


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    v = str(value).strip()
    if not v or v.lower() in ("null", "none", "never"):
        return None
    if v.isdigit():
        n = int(v)
        if n > 10**11:
            n //= 1000
        return datetime.fromtimestamp(n, tz=timezone.utc)
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def read_rows(path: str | Path) -> list[dict]:
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig")
    if p.suffix.lower() in (".jsonl", ".ndjson"):
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if p.suffix.lower() == ".json":
        data = json.loads(text)
        return data if isinstance(data, list) else data.get("users", [])
    dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|") if text.strip() else csv.excel
    return list(csv.DictReader(text.splitlines(), dialect=dialect))


def audit_rows(
    rows: list[dict],
    policy: dict,
    id_col: str | None = None,
    hash_col: str | None = None,
    login_col: str | None = None,
    stale_days: int = 180,
    now: datetime | None = None,
) -> AuditResult:
    if not rows:
        return AuditResult([])
    columns = list(rows[0].keys())
    hc = _pick(columns, HASH_COLUMNS, hash_col)
    if hc is None:
        raise ValueError(f"no password-hash column found; pass --hash-col (columns: {', '.join(columns)})")
    ic = _pick(columns, ID_COLUMNS, id_col)
    lc = _pick(columns, LOGIN_COLUMNS, login_col)
    now = now or datetime.now(timezone.utc)

    accounts: list[Account] = []
    by_hash: dict[str, list[int]] = defaultdict(list)
    skipped = 0
    for n, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            skipped += 1
            continue
        raw = row.get(hc)
        value = "" if raw is None else str(raw).strip()
        user = str(row.get(ic, "")).strip() if ic else ""
        user = user or f"row-{n}"
        info = identify(value)
        acct = Account(user, info, [assess(info, policy)], fingerprint(value) if value else "", _parse_time(row.get(lc)) if lc else None)
        accounts.append(acct)
        if info.family not in ("empty", "locked"):
            by_hash[value].append(len(accounts) - 1)

    groups = []
    for value, idxs in by_hash.items():
        if len(idxs) < 2:
            continue
        info = accounts[idxs[0]].info
        if info.family == "plaintext" or not info.salted:
            f = Finding("critical", "HA30", f"{len(idxs)} accounts share one password (identical unsalted hash)", "force-reset", {"group": fingerprint(value)})
        else:
            f = Finding("high", "HA31", f"{len(idxs)} accounts have the same salted hash: same salt and password, likely a seeded or default password", "force-reset", {"group": fingerprint(value)})
        for i in idxs:
            accounts[i].findings.append(f)
        groups.append({"group": fingerprint(value), "scheme": info.scheme, "size": len(idxs), "users": [accounts[i].user for i in idxs], "code": f.code})
    groups.sort(key=lambda g: -g["size"])

    for a in accounts:
        if a.action == "rehash-on-login" and a.last_login is not None:
            age = (now - a.last_login).days
            if age > stale_days:
                a.findings.append(Finding(
                    "info", "HA40",
                    f"last login {age} days ago: rehash-on-login will not reach this account, reset or expire it",
                    "force-reset", {"days_since_login": age},
                ))
    return AuditResult(accounts, groups, skipped)


def audit_file(path: str | Path, policy: dict, **kw) -> AuditResult:
    return audit_rows(read_rows(path), policy, **kw)


def severity_at_least(sev: str, threshold: str) -> bool:
    return SEVERITY_ORDER[sev] >= SEVERITY_ORDER[threshold]
