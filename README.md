# hashaudit

[![CI](https://github.com/nikbhtt/hashaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/hashaudit/actions/workflows/ci.yml)

Audit an export of **your own** application's user table for weak, legacy and shared password hashes, and get a per-user plan: which accounts can be upgraded silently on next login and which need a forced reset.

Old apps collect password debt. A table can hold MD5 hashes from the first version, Django PBKDF2 at 36,000 iterations from 2017, bcrypt at cost 8 from a copied tutorial, and a handful of seeded accounts that all share `Welcome123`. Before a security review, a breach-readiness exercise or a migration to argon2id, someone has to find out what is actually in that column. hashaudit answers that in one pass, without cracking anything and without printing a single hash.

## What it checks

| Code | Severity | Problem |
|---|---|---|
| HA01 | critical | value does not look like a hash at all, likely a stored plaintext password |
| HA10 | critical | unsalted fast hash: bare MD5/NTLM, SHA-1, SHA-2, MySQL `PASSWORD()`, LDAP `{SHA}` |
| HA11 | high | salted but fast hash (Django `sha1$salt$...`, LDAP `{SSHA}`): no work factor |
| HA12 | critical | DES crypt (only the first 8 characters count) |
| HA13 | high | md5-crypt, Apache apr1, phpass (WordPress/phpBB): fixed low work factor |
| HA14 | medium | sha256/sha512-crypt under 100,000 rounds |
| HA20 | high | bcrypt `$2x$` hashes from the buggy pre-2011 crypt_blowfish |
| HA21 | medium | bcrypt cost below policy (default 10) |
| HA22 | medium | argon2 that is not argon2id, or below m=19 MiB / t=2 |
| HA23 | medium | scrypt below N=2^17, r=8 |
| HA24/25 | high/medium | PBKDF2 with empty salt, or iterations below OWASP minimums (600k SHA-256, 210k SHA-512, 1.3M SHA-1); more than 10x short is high |
| HA30 | critical | several accounts share one unsalted hash, so they share one password |
| HA31 | high | several accounts have the identical *salted* hash: a seeded, copied or default password |
| HA40 | info | weak hash on an account idle longer than `--stale-days`: rehash-on-login will never reach it |
| HA02/03/04 | info/medium | empty hash (SSO-only?), locked account, unrecognised format |

Defaults follow the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Override them with `--policy policy.json`, for example `{"bcrypt_cost": 12}`. Unknown keys are rejected so a typo cannot silently weaken the policy.

Recognised formats: bcrypt (`$2a$`, `$2b$`, `$2y$`, `$2x$`), argon2id/i/d, scrypt (passlib, Django, Werkzeug), PBKDF2 (Django, passlib, Werkzeug), sha256/sha512-crypt, md5-crypt, apr1, phpass, DES crypt, Django legacy `sha1$`/`md5$`/`unsalted_*`, LDAP `{SHA}`/`{SSHA}`/`{MD5}`/`{SMD5}`, MySQL 4.1+, and bare hex or base64 digests.

## Usage

```bash
pip install git+https://github.com/nikbhtt/hashaudit
hashaudit users.csv --md report.md --plan plan.csv --json full.json
```

Input can be CSV, TSV, semicolon-separated, JSON or JSONL. Columns are detected automatically (`password_hash`, `password`, `encrypted_password`, ... for the hash; `id`, `username`, `email`, ... for the user; `last_login`, `last_sign_in_at`, ... for activity). Use `--hash-col`, `--id-col` and `--login-col` when your names differ. Timestamps can be ISO 8601 or Unix seconds/milliseconds.

Export only the columns you need, for example:

```sql
SELECT id, password AS password_hash, last_login FROM auth_user;
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` bad input. That makes it usable as a scheduled check against a nightly export.

## Sample run

`examples/make_export.py` builds a 116-row synthetic table. PBKDF2, scrypt, MD5, SHA-1 and Django legacy rows are real hashes of made-up passwords created with `hashlib`; bcrypt and argon2 rows are format-valid strings with random bytes, since only their parameters are read.

```text
$ python examples/make_export.py && hashaudit examples/out/users.csv --plan plan.csv
hashaudit: 116 accounts, worst severity critical
  by severity: critical=13, high=9, medium=14, info=2, ok=78
  by scheme:   bcrypt=44, argon2id=40, pbkdf2-sha256=14, sha1=6, md5-or-ntlm=6, plaintext=1, locked=1, scrypt=1, argon2i=1, des-crypt=1, empty=1
  actions:     force-reset=27, none=79, rehash-on-login=9, review=1

Findings:
  [critical] HA10 x6: unsalted fast hash (md5-or-ntlm); cracks at GPU speed and leaks shared passwords
  [critical] HA10 x5: unsalted fast hash (sha1); cracks at GPU speed and leaks shared passwords
  [critical] HA30 x5: accounts sharing one password (identical unsalted hash)
  [critical] HA01 x1: value looks like a stored plaintext password
  [critical] HA12 x1: DES crypt: 8-character limit and trivially cracked
  [high    ] HA25 x6: pbkdf2-sha256 at 36,000 iterations, policy is 600,000
  [high    ] HA31 x2: accounts with an identical salted hash (seeded or copied password)
  [high    ] HA11 x1: salted but fast hash (sha1); no work factor
  [medium  ] HA21 x12: bcrypt cost 8 is below 10
  [medium  ] HA23 x1: scrypt N=16384 r=8 is below N=131072 r=8
  [medium  ] HA22 x1: argon2 below policy: argon2i instead of argon2id; memory 4096 KiB < 19456
  [info    ] HA40 x19: weak hash on an account idle past --stale-days; rehash-on-login will not reach it
  ...

Shared hashes (grouped by fingerprint, hashes not shown):
  f1b927b0f2 sha1 x5: u108, u107, u106, u105, u104
  e6efa2de87 bcrypt x2: u114, u115
```

`plan.csv` lists every account that needs work:

```csv
user,action,severity,scheme,codes
u098,force-reset,critical,md5-or-ntlm,HA10;HA40
u104,force-reset,critical,sha1,HA10;HA30
...
```

## Using the plan

- **rehash-on-login**: on the next successful login, verify with the old scheme and store a fresh argon2id (or bcrypt cost 12) hash. Most frameworks support this natively (Django `PASSWORD_HASHERS`, passlib `CryptContext(deprecated="auto")`, Spring `DelegatingPasswordEncoder`).
- **force-reset**: plaintext values, shared passwords and weak hashes on idle accounts. Invalidate the stored value and send a reset link, or expire the account.
- For accounts you cannot reach, wrapping the old hash (for example `argon2id(md5(password))`) upgrades storage immediately without waiting for a login.

## Privacy and scope

- Hash values never appear in any output. Duplicates are grouped by the first 10 hex characters of a SHA-256 of the stored value.
- Nothing is cracked, guessed or compared against wordlists, and nothing leaves your machine.
- Run it only on data you are responsible for. Treat the export file itself as sensitive and delete it after the audit.

## Development

```bash
pip install -e ".[dev]"
pytest -q   # 40 tests
```

MIT licence.
