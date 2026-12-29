"""Recognise password-hash formats and pull out their cost parameters.

Only the structure of each string is inspected. Nothing here tries to crack
or verify a password.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

HEX = re.compile(r"^[0-9a-fA-F]+$")
CRYPT64 = re.compile(r"^[./0-9A-Za-z]+$")


@dataclass
class HashInfo:
    scheme: str  # e.g. "bcrypt", "argon2id", "pbkdf2-sha256", "md5", "plaintext"
    family: str  # "modern", "legacy-crypt", "fast", "plaintext", "empty", "unknown"
    salted: bool
    params: dict = field(default_factory=dict)
    note: str = ""


def _int(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _bcrypt(h: str) -> HashInfo | None:
    m = re.match(r"^\$(2[abxy]?)\$(\d{2})\$([./A-Za-z0-9]{53})$", h)
    if not m:
        return None
    variant, cost = m.group(1), int(m.group(2))
    note = "the $2x$ prefix marks hashes from the buggy pre-2011 crypt_blowfish" if variant == "2x" else ""
    return HashInfo("bcrypt", "modern", True, {"variant": variant, "cost": cost}, note)


def _argon2(h: str) -> HashInfo | None:
    m = re.match(r"^\$(argon2(?:id|i|d))\$(?:v=(\d+)\$)?m=(\d+),t=(\d+),p=(\d+)\$[^$]+\$[^$]+$", h)
    if not m:
        return None
    return HashInfo(
        m.group(1),
        "modern",
        True,
        {"version": _int(m.group(2)), "memory_kib": int(m.group(3)), "time": int(m.group(4)), "parallelism": int(m.group(5))},
    )


def _scrypt(h: str) -> HashInfo | None:
    # passlib: $scrypt$ln=16,r=8,p=1$salt$hash
    m = re.match(r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$[^$]+\$[^$]+$", h)
    if m:
        return HashInfo("scrypt", "modern", True, {"n": 2 ** int(m.group(1)), "r": int(m.group(2)), "p": int(m.group(3))})
    # Django 4.0+: scrypt$N$salt$r$p$hash
    m = re.match(r"^scrypt\$(\d+)\$[^$]+\$(\d+)\$(\d+)\$[^$]+$", h)
    if m:
        return HashInfo("scrypt", "modern", True, {"n": int(m.group(1)), "r": int(m.group(2)), "p": int(m.group(3))})
    return None


def _pbkdf2(h: str) -> HashInfo | None:
    # Django: pbkdf2_sha256$600000$salt$hash ; pbkdf2_sha1$...
    m = re.match(r"^pbkdf2_(sha1|sha256|sha512)\$(\d+)\$([^$]*)\$[^$]+$", h)
    if m:
        return HashInfo(f"pbkdf2-{m.group(1)}", "modern", bool(m.group(3)), {"iterations": int(m.group(2))})
    # passlib: $pbkdf2-sha256$29000$salt$hash  and  $pbkdf2$iter$salt$hash (sha1)
    m = re.match(r"^\$pbkdf2(?:-(sha1|sha256|sha512))?\$(\d+)\$([^$]*)\$[^$]+$", h)
    if m:
        return HashInfo(f"pbkdf2-{m.group(1) or 'sha1'}", "modern", bool(m.group(3)), {"iterations": int(m.group(2))})
    # Werkzeug: pbkdf2:sha256:600000$salt$hash
    m = re.match(r"^pbkdf2:(sha1|sha256|sha512)(?::(\d+))?\$([^$]*)\$[^$]+$", h)
    if m:
        iters = int(m.group(2)) if m.group(2) else 260000
        return HashInfo(f"pbkdf2-{m.group(1)}", "modern", bool(m.group(3)), {"iterations": iters})
    return None


def _scrypt_werkzeug(h: str) -> HashInfo | None:
    m = re.match(r"^scrypt:(\d+):(\d+):(\d+)\$[^$]+\$[^$]+$", h)
    if m:
        return HashInfo("scrypt", "modern", True, {"n": int(m.group(1)), "r": int(m.group(2)), "p": int(m.group(3))})
    return None


def _sha_crypt(h: str) -> HashInfo | None:
    m = re.match(r"^\$(5|6)\$(?:rounds=(\d+)\$)?([^$]{0,16})\$[./0-9A-Za-z]+$", h)
    if not m:
        return None
    rounds = int(m.group(2)) if m.group(2) else 5000
    return HashInfo("sha256-crypt" if m.group(1) == "5" else "sha512-crypt", "legacy-crypt", True, {"rounds": rounds})


def _legacy_crypt(h: str) -> HashInfo | None:
    if re.match(r"^\$1\$[^$]{0,8}\$[./0-9A-Za-z]{22}$", h):
        return HashInfo("md5-crypt", "legacy-crypt", True, {"rounds": 1000})
    if re.match(r"^\$apr1\$[^$]{0,8}\$[./0-9A-Za-z]{22}$", h):
        return HashInfo("apr1-md5", "legacy-crypt", True, {"rounds": 1000})
    m = re.match(r"^\$[PH]\$([./0-9A-Za-z])[./0-9A-Za-z]{30}$", h)
    if m:
        log2 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".index(m.group(1))
        return HashInfo("phpass", "legacy-crypt", True, {"rounds": 2 ** log2})
    if len(h) == 13 and CRYPT64.match(h):
        return HashInfo("des-crypt", "legacy-crypt", True, {}, "DES crypt only uses the first 8 characters of a password")
    return None


def _salted_fast(h: str) -> HashInfo | None:
    # Django legacy: sha1$salt$hex, md5$salt$hex, unsalted_md5$$hex, unsalted_sha1$$hex
    m = re.match(r"^(sha1|md5|unsalted_md5|unsalted_sha1|crypt)\$([^$]*)\$([0-9a-fA-F]+|[./0-9A-Za-z]+)$", h)
    if m:
        algo = m.group(1).replace("unsalted_", "")
        salted = bool(m.group(2)) and not m.group(1).startswith("unsalted")
        return HashInfo(algo, "fast", salted, {})
    m = re.match(r"^\{(SSHA|SHA|SMD5|MD5|SSHA256|SSHA512)\}([A-Za-z0-9+/=]+)$", h, re.I)
    if m:
        tag = m.group(1).upper()
        algo = {"SSHA": "sha1", "SHA": "sha1", "SMD5": "md5", "MD5": "md5", "SSHA256": "sha256", "SSHA512": "sha512"}[tag]
        return HashInfo(algo, "fast", tag.startswith("S") and tag != "SHA", {"ldap": tag})
    if re.match(r"^\*[0-9A-F]{40}$", h):
        return HashInfo("mysql41", "fast", False, {}, "MySQL PASSWORD(): double SHA-1, no salt")
    return None


_HEX_LENGTHS = {32: "md5-or-ntlm", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}


def _bare_hex(h: str) -> HashInfo | None:
    if HEX.match(h) and len(h) in _HEX_LENGTHS:
        return HashInfo(_HEX_LENGTHS[len(h)], "fast", False, {}, "bare hex digest, no salt or cost stored")
    return None


def _looks_like_base64_digest(h: str) -> bool:
    try:
        raw = base64.b64decode(h, validate=True)
    except Exception:
        return False
    return len(raw) in (16, 20, 32, 64) and len(h) >= 22


PARSERS = (_bcrypt, _argon2, _scrypt, _scrypt_werkzeug, _pbkdf2, _sha_crypt, _legacy_crypt, _salted_fast, _bare_hex)


def identify(value: str | None) -> HashInfo:
    h = (value or "").strip()
    if not h:
        return HashInfo("empty", "empty", False, {}, "no password hash stored")
    if h in ("!", "*", "!!", "x") or h.startswith("!$") or h.startswith("*$"):
        return HashInfo("locked", "locked", False, {}, "account is locked or has no password login")
    for parser in PARSERS:
        info = parser(h)
        if info:
            return info
    if _looks_like_base64_digest(h):
        return HashInfo("base64-digest", "fast", False, {}, "base64 digest with no salt or cost stored")
    if h.startswith("$") or "$" in h[1:]:
        return HashInfo("unknown", "unknown", False, {}, "unrecognised hash format")
    return HashInfo("plaintext", "plaintext", False, {}, "value does not match any hash format; may be a stored password")
