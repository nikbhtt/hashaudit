"""Minimum cost settings, taken from the OWASP Password Storage Cheat Sheet.

Override any of them with a JSON file passed to --policy.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .formats import HashInfo

DEFAULT_POLICY = {
    "bcrypt_cost": 10,
    "argon2_memory_kib": 19456,
    "argon2_time": 2,
    "scrypt_n": 2 ** 17,
    "scrypt_r": 8,
    "pbkdf2-sha1_iterations": 1_300_000,
    "pbkdf2-sha256_iterations": 600_000,
    "pbkdf2-sha512_iterations": 210_000,
}

SEVERITY_ORDER = {"ok": 0, "info": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    action: str  # "none", "rehash-on-login", "force-reset", "review"
    details: dict = field(default_factory=dict)


def load_policy(path: str | None) -> dict:
    policy = dict(DEFAULT_POLICY)
    if path:
        with open(path, encoding="utf-8") as fh:
            overrides = json.load(fh)
        unknown = set(overrides) - set(policy)
        if unknown:
            raise ValueError(f"unknown policy keys: {', '.join(sorted(unknown))}")
        policy.update(overrides)
    return policy


def assess(info: HashInfo, policy: dict) -> Finding:
    s, p = info.scheme, info.params
    if info.family == "plaintext":
        return Finding("critical", "HA01", "value looks like a stored plaintext password", "force-reset")
    if info.family == "empty":
        return Finding("info", "HA02", "no password hash (SSO-only or never set?)", "review")
    if info.family == "locked":
        return Finding("info", "HA03", "account locked or password login disabled", "none")
    if info.family == "unknown":
        return Finding("medium", "HA04", "unrecognised hash format, check by hand", "review")
    if info.family == "fast":
        if not info.salted:
            return Finding("critical", "HA10", f"unsalted fast hash ({s}); cracks at GPU speed and leaks shared passwords", "rehash-on-login", {"scheme": s})
        return Finding("high", "HA11", f"salted but fast hash ({s}); no work factor", "rehash-on-login", {"scheme": s})
    if s == "des-crypt":
        return Finding("critical", "HA12", "DES crypt: 8-character limit and trivially cracked", "rehash-on-login")
    if s in ("md5-crypt", "apr1-md5", "phpass"):
        return Finding("high", "HA13", f"legacy {s} with a fixed low work factor", "rehash-on-login", {"rounds": p.get("rounds")})
    if s in ("sha256-crypt", "sha512-crypt"):
        if p.get("rounds", 5000) < 100_000:
            return Finding("medium", "HA14", f"{s} at {p.get('rounds')} rounds; move to argon2id or bcrypt", "rehash-on-login", {"rounds": p.get("rounds")})
        return Finding("info", "HA15", f"{s} with {p.get('rounds')} rounds; acceptable, argon2id preferred", "none")
    if s == "bcrypt":
        if p.get("variant") == "2x":
            return Finding("high", "HA20", "bcrypt $2x$ hash from the buggy crypt_blowfish implementation", "rehash-on-login")
        if p["cost"] < policy["bcrypt_cost"]:
            return Finding("medium", "HA21", f"bcrypt cost {p['cost']} is below {policy['bcrypt_cost']}", "rehash-on-login", {"cost": p["cost"]})
        return Finding("ok", "HA00", "meets policy", "none")
    if s.startswith("argon2"):
        weak = []
        if s != "argon2id":
            weak.append(f"{s} instead of argon2id")
        if p["memory_kib"] < policy["argon2_memory_kib"]:
            weak.append(f"memory {p['memory_kib']} KiB < {policy['argon2_memory_kib']}")
        if p["time"] < policy["argon2_time"] and p["memory_kib"] < 2 * policy["argon2_memory_kib"]:
            weak.append(f"t={p['time']} < {policy['argon2_time']}")
        if weak:
            return Finding("medium", "HA22", "argon2 below policy: " + "; ".join(weak), "rehash-on-login", dict(p))
        return Finding("ok", "HA00", "meets policy", "none")
    if s == "scrypt":
        if p["n"] < policy["scrypt_n"] or p["r"] < policy["scrypt_r"]:
            return Finding("medium", "HA23", f"scrypt N={p['n']} r={p['r']} is below N={policy['scrypt_n']} r={policy['scrypt_r']}", "rehash-on-login", dict(p))
        return Finding("ok", "HA00", "meets policy", "none")
    if s.startswith("pbkdf2-"):
        if not info.salted:
            return Finding("high", "HA24", f"{s} with an empty salt", "rehash-on-login")
        need = policy[f"{s}_iterations"]
        if p["iterations"] < need:
            sev = "high" if p["iterations"] < need // 10 else "medium"
            return Finding(sev, "HA25", f"{s} at {p['iterations']:,} iterations, policy is {need:,}", "rehash-on-login", {"iterations": p["iterations"]})
        return Finding("ok", "HA00", "meets policy", "none")
    return Finding("medium", "HA04", f"no policy rule for {s}", "review")


def worst(a: str, b: str) -> str:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b
