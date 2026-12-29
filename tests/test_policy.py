import json

import pytest

from hashaudit.formats import identify
from hashaudit.policy import DEFAULT_POLICY, assess, load_policy


def sev(value, policy=DEFAULT_POLICY):
    f = assess(identify(value), policy)
    return f.severity, f.code


def test_modern_hashes_meeting_policy_are_ok():
    assert sev("$2b$12$" + "a" * 53) == ("ok", "HA00")
    assert sev("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA") == ("ok", "HA00")
    assert sev("pbkdf2_sha256$600000$salt$aGFzaA==") == ("ok", "HA00")
    assert sev("$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA") == ("ok", "HA00")


def test_below_cost_is_medium_and_far_below_is_high():
    assert sev("$2b$08$" + "a" * 53) == ("medium", "HA21")
    assert sev("pbkdf2_sha256$400000$salt$aGFzaA==") == ("medium", "HA25")
    assert sev("pbkdf2_sha256$36000$salt$aGFzaA==") == ("high", "HA25")
    assert sev("scrypt$16384$salt$8$1$aGFzaA==") == ("medium", "HA23")


def test_argon2i_and_low_memory_flagged():
    s, code = sev("$argon2i$v=19$m=4096,t=3,p=1$c2FsdA$aGFzaA")
    assert (s, code) == ("medium", "HA22")
    msg = assess(identify("$argon2i$v=19$m=4096,t=3,p=1$c2FsdA$aGFzaA"), DEFAULT_POLICY).message
    assert "argon2id" in msg and "4096" in msg


def test_argon2_high_memory_offsets_low_time():
    # OWASP lists m=46MiB,t=1 as an equivalent option
    assert sev("$argon2id$v=19$m=47104,t=1,p=1$c2FsdA$aGFzaA") == ("ok", "HA00")


def test_legacy_and_fast_severities():
    assert sev("5f4dcc3b5aa765d61d8327deb882cf99") == ("critical", "HA10")
    assert sev("sha1$abc$" + "0" * 40) == ("high", "HA11")
    assert sev("rl.3StKT.4T8M") == ("critical", "HA12")
    assert sev("$1$saltsalt$" + "A" * 22) == ("high", "HA13")
    assert sev("$6$saltsalt$" + "A" * 86) == ("medium", "HA14")
    assert sev("$2x$12$" + "a" * 53) == ("high", "HA20")
    assert sev("hunter2") == ("critical", "HA01")


def test_policy_override_file(tmp_path):
    f = tmp_path / "p.json"
    f.write_text(json.dumps({"bcrypt_cost": 13}))
    pol = load_policy(str(f))
    assert sev("$2b$12$" + "a" * 53, pol) == ("medium", "HA21")
    f.write_text(json.dumps({"bcrypt_cots": 13}))
    with pytest.raises(ValueError, match="unknown policy keys"):
        load_policy(str(f))
