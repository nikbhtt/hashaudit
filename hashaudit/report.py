"""Text, Markdown, JSON and rehash-plan CSV output. Hash values are never printed."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .audit import AuditResult
from .policy import SEVERITY_ORDER

SEV_LIST = ("critical", "high", "medium", "info", "ok")
GROUP_MESSAGES = {
    "HA30": "accounts sharing one password (identical unsalted hash)",
    "HA31": "accounts with an identical salted hash (seeded or copied password)",
    "HA40": "weak hash on an account idle past --stale-days; rehash-on-login will not reach it",
}


def _issue_table(result: AuditResult) -> list[tuple[str, str, str, int]]:
    c: Counter = Counter()
    sev_of, msg_of = {}, {}
    for a in result.accounts:
        for f in a.findings:
            if f.code == "HA00":
                continue
            key = (f.code, a.info.scheme if f.code not in ("HA30", "HA31", "HA40") else "*")
            c[key] += 1
            sev_of[key] = f.severity
            msg_of[key] = GROUP_MESSAGES.get(f.code, f.message)
    rows = [(sev_of[k], k[0], msg_of[k], n) for k, n in c.items()]
    rows.sort(key=lambda r: (-SEVERITY_ORDER[r[0]], -r[3]))
    return rows


def to_text(result: AuditResult) -> str:
    c = result.counts()
    out = [f"hashaudit: {c['accounts']} accounts, worst severity {result.worst()}"]
    out.append("  by severity: " + ", ".join(f"{s}={c['by_severity'].get(s, 0)}" for s in SEV_LIST))
    out.append("  by scheme:   " + ", ".join(f"{k}={v}" for k, v in sorted(c["by_scheme"].items(), key=lambda kv: -kv[1])))
    out.append("  actions:     " + ", ".join(f"{k}={v}" for k, v in sorted(c["by_action"].items())))
    issues = _issue_table(result)
    if issues:
        out.append("")
        out.append("Findings:")
        for sev, code, msg, n in issues:
            out.append(f"  [{sev:8}] {code} x{n}: {msg}")
    if result.shared_groups:
        out.append("")
        out.append("Shared hashes (grouped by fingerprint, hashes not shown):")
        for g in result.shared_groups[:20]:
            users = ", ".join(g["users"][:8]) + (" ..." if g["size"] > 8 else "")
            out.append(f"  {g['group']} {g['scheme']} x{g['size']}: {users}")
    if result.skipped_rows:
        out.append(f"\nSkipped {result.skipped_rows} malformed rows.")
    return "\n".join(out) + "\n"


def to_markdown(result: AuditResult) -> str:
    c = result.counts()
    md = ["# Password hash audit", "", f"**{c['accounts']} accounts**, worst severity **{result.worst()}**.", ""]
    md += ["| Severity | Accounts |", "|---|---|"] + [f"| {s} | {c['by_severity'].get(s, 0)} |" for s in SEV_LIST]
    md += ["", "| Scheme | Accounts |", "|---|---|"]
    md += [f"| {k} | {v} |" for k, v in sorted(c["by_scheme"].items(), key=lambda kv: -kv[1])]
    issues = _issue_table(result)
    if issues:
        md += ["", "## Findings", "", "| Severity | Code | Issue | Accounts |", "|---|---|---|---|"]
        md += [f"| {s} | {code} | {msg} | {n} |" for s, code, msg, n in issues]
    if result.shared_groups:
        md += ["", "## Shared hashes", "", "| Group | Scheme | Accounts |", "|---|---|---|"]
        md += [f"| `{g['group']}` | {g['scheme']} | {g['size']} |" for g in result.shared_groups[:20]]
    md += ["", "Hash values are never written to this report. Groups use a SHA-256 fingerprint of the stored hash."]
    return "\n".join(md) + "\n"


def to_json(result: AuditResult) -> str:
    return json.dumps({
        "summary": result.counts(),
        "worst": result.worst(),
        "shared_groups": result.shared_groups,
        "accounts": [
            {
                "user": a.user,
                "scheme": a.info.scheme,
                "params": a.info.params,
                "severity": a.severity,
                "action": a.action,
                "fingerprint": a.fingerprint,
                "findings": [{"code": f.code, "severity": f.severity, "message": f.message} for f in a.findings if f.code != "HA00"],
            }
            for a in result.accounts
        ],
    }, indent=2, default=str)


def to_rehash_csv(result: AuditResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["user", "action", "severity", "scheme", "codes"])
    for a in sorted(result.accounts, key=lambda a: (-SEVERITY_ORDER[a.severity], a.user)):
        if a.action in ("none",):
            continue
        codes = ";".join(f.code for f in a.findings if f.code != "HA00")
        w.writerow([a.user, a.action, a.severity, a.info.scheme, codes])
    return buf.getvalue()
