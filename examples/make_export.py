"""Build a synthetic user-table export that mixes good and bad password storage.

PBKDF2, scrypt, MD5, SHA-1 and Django legacy values are real hashes made with
hashlib from made-up passwords. bcrypt and argon2 rows are structurally valid
strings with random salt/digest bytes, because the auditor only reads their
cost parameters. No real users or passwords are involved.
"""

import base64
import csv
import hashlib
import os
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

rng = random.Random(7)
B64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)


def b64(n: int) -> str:
    return base64.b64encode(bytes(rng.randrange(256) for _ in range(n))).decode().rstrip("=")


def bcrypt_like(cost: int) -> str:
    return f"$2b${cost:02d}$" + "".join(rng.choice(B64) for _ in range(53))


def argon2_like(m: int, t: int, p: int, kind: str = "argon2id") -> str:
    return f"${kind}$v=19$m={m},t={t},p={p}${b64(16)}${b64(32)}"


def pbkdf2_django(pw: str, iters: int) -> str:
    salt = b64(12)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), iters)
    return f"pbkdf2_sha256${iters}${salt}${base64.b64encode(dk).decode()}"


def scrypt_django(pw: str, n: int) -> str:
    salt = b64(12)
    dk = hashlib.scrypt(pw.encode(), salt=salt.encode(), n=n, r=8, p=1, maxmem=2**26, dklen=64)
    return f"scrypt${n}${salt}$8$1${base64.b64encode(dk).decode()}"


def main(out: str) -> None:
    rows = []
    def add(user, value, days_ago):
        rows.append({"id": user, "email": f"{user}@example.test", "password_hash": value,
                     "last_login": (NOW - timedelta(days=days_ago)).isoformat()})

    for i in range(40):
        add(f"u{i:03d}", argon2_like(19456, 2, 1), rng.randrange(1, 60))
    for i in range(40, 70):
        add(f"u{i:03d}", bcrypt_like(12), rng.randrange(1, 90))
    for i in range(70, 82):
        add(f"u{i:03d}", bcrypt_like(8), rng.randrange(1, 400))          # low cost
    for i in range(82, 90):
        add(f"u{i:03d}", pbkdf2_django(f"pw{i}", 600_000 // 100 * 100), rng.randrange(1, 30))
    for i in range(90, 96):
        add(f"u{i:03d}", pbkdf2_django(f"pw{i}", 36_000), rng.randrange(1, 900))  # old Django default
    add("u096", scrypt_django("pw96", 2**14), 10)                          # low-N scrypt
    add("u097", argon2_like(4096, 3, 1, "argon2i"), 5)                    # weak argon2i
    for i in range(98, 104):
        add(f"u{i:03d}", hashlib.md5(f"legacy{i}".encode()).hexdigest(), rng.randrange(200, 1500))
    shared = hashlib.sha1(b"Welcome123").hexdigest()                      # same password, unsalted
    for i in range(104, 109):
        add(f"u{i:03d}", shared, rng.randrange(1, 40))
    salt = "abc12"
    add("u109", f"sha1${salt}${hashlib.sha1((salt + 'pw109').encode()).hexdigest()}", 30)
    add("u110", "Summer2024!", 3)                                         # plaintext
    add("u111", "", 12)                                                   # SSO only
    add("u112", "!", 700)                                                 # locked
    add("u113", "rl.3StKT.4T8M", 2000)                                    # DES crypt shape
    seeded = bcrypt_like(12)
    add("u114", seeded, 4); add("u115", seeded, 4)                        # copied salted hash
    rng.shuffle(rows)

    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["id", "email", "password_hash", "last_login"])
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "out", "users.csv"))
