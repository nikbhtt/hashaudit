import hashlib

import pytest

from hashaudit.formats import identify

BC = "$2b$12$" + "a" * 53


@pytest.mark.parametrize("value,scheme,family", [
    (BC, "bcrypt", "modern"),
    ("$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo", "argon2id", "modern"),
    ("$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA", "scrypt", "modern"),
    ("scrypt$16384$salt$8$1$aGFzaA==", "scrypt", "modern"),
    ("pbkdf2_sha256$600000$salt$aGFzaA==", "pbkdf2-sha256", "modern"),
    ("$pbkdf2-sha512$25000$c2FsdA$aGFzaA", "pbkdf2-sha512", "modern"),
    ("pbkdf2:sha256:600000$salt$abcdef", "pbkdf2-sha256", "modern"),
    ("$6$rounds=656000$saltsalt$" + "A" * 86, "sha512-crypt", "legacy-crypt"),
    ("$6$saltsalt$" + "A" * 86, "sha512-crypt", "legacy-crypt"),
    ("$1$saltsalt$" + "A" * 22, "md5-crypt", "legacy-crypt"),
    ("$P$B" + "a" * 30, "phpass", "legacy-crypt"),
    ("rl.3StKT.4T8M", "des-crypt", "legacy-crypt"),
    (hashlib.md5(b"x").hexdigest(), "md5-or-ntlm", "fast"),
    (hashlib.sha1(b"x").hexdigest(), "sha1", "fast"),
    (hashlib.sha256(b"x").hexdigest(), "sha256", "fast"),
    ("*" + "A" * 40, "mysql41", "fast"),
    ("{SSHA}c2FsdGVkc2hhMWRpZ2VzdHNhbHQ=", "sha1", "fast"),
    ("sha1$abc$" + hashlib.sha1(b"abcpw").hexdigest(), "sha1", "fast"),
    ("Summer2024!", "plaintext", "plaintext"),
    ("", "empty", "empty"),
    ("!", "locked", "locked"),
    ("$zz$weird$thing", "unknown", "unknown"),
])
def test_identify_schemes(value, scheme, family):
    info = identify(value)
    assert (info.scheme, info.family) == (scheme, family)


def test_bcrypt_params_and_buggy_variant():
    assert identify(BC).params == {"variant": "2b", "cost": 12}
    assert identify("$2x$10$" + "b" * 53).params["variant"] == "2x"


def test_argon2_params_parsed():
    p = identify("$argon2i$v=19$m=4096,t=3,p=1$c2FsdA$aGFzaA").params
    assert p == {"version": 19, "memory_kib": 4096, "time": 3, "parallelism": 1}


def test_salt_detection():
    assert identify("sha1$abc$" + "0" * 40).salted is True
    assert identify("unsalted_md5$$" + "0" * 32).salted is False
    assert identify("{SHA}" + "A" * 27 + "=").salted is False
    assert identify(hashlib.sha1(b"x").hexdigest()).salted is False


def test_phpass_rounds_from_cost_char():
    # 'B' is index 13 in the phpass alphabet -> 2**13 rounds
    assert identify("$P$B" + "a" * 30).params["rounds"] == 2 ** 13
