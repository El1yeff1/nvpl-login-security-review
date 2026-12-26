# Login Security Review

### Intentional flaws. Real exploits. A hardened fix — with before/after proof.

[![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![CVSS v3.1](https://img.shields.io/badge/CVSS%20v3.1-scored-orange)](https://www.first.org/cvss/)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%202021-red)](https://owasp.org/Top10/)
[![Lab only](https://img.shields.io/badge/scope-localhost%20lab%20only-success)](#ethics--legal-disclaimer)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An **NV ProjectLab** Cybersecurity (Junior) admission assignment: build a deliberately vulnerable login page, find at least three real weaknesses, rate them, fix them, and prove the fixes with retests.

This repo contains:

- `vulnerable/` — a small Flask + SQLite login app with intentional flaws  
- `fixed/` — the hardened twin (parameterized queries, bcrypt, rate limits, CSRF, secure cookies…)  
- `exploits/` — runnable PoCs that hit **only** those local apps  
- `evidence/` — real HTTP transcripts and screenshots from those runs  
- [`report/Nuran_Eliyev_NVPL_Cyber.pdf`](report/Nuran_Eliyev_NVPL_Cyber.pdf) — the full PDF write-up (Azerbaijani)

> **Author:** Nuran Eliyev · **Stack:** Python · Flask · SQLite · bcrypt · Playwright (screenshots)

---

## Ethics / legal disclaimer

**All testing in this repository is local-only.**

| Rule | Detail |
|------|--------|
| Bind address | Both apps listen on `127.0.0.1` only |
| Targets | Only the apps in *this* repo |
| Not for production | `vulnerable/` must never be deployed |
| Authorization | Do not run the exploit scripts against any third-party or real system |

Unauthorized testing of systems you do not own is illegal. The goal of this lab is to **see** weaknesses and **propose** fixes — not to attack anyone.

The hardcoded secret `dev-secret-123` in `vulnerable/app.py` is intentional (Finding #05). Do not reuse it anywhere else.

See also [`SECURITY.md`](SECURITY.md).

---

## Findings at a glance

| # | Vulnerability | Severity | CVSS v3.1 | OWASP Top 10 (2021) |
|---|---------------|----------|-----------|---------------------|
| 01 | SQL Injection (login bypass) | **Critical** | **9.8** | A03 — Injection |
| 02 | Unsalted MD5 password storage | **Medium** | **5.9** | A02 — Cryptographic Failures |
| 03 | No rate limiting (brute-force) | **Medium** | **5.9** | A07 — Identification & Auth Failures |
| 04 | Username enumeration (+ verbose SQL errors) | **Low** | **5.3** | A07 / A05 |
| 05 | Security misconfiguration (debug/RCE, secret, cookies, CSRF) | **Critical** | **9.8** | A05 — Security Misconfiguration |

CVSS vectors assume an internet-facing deployment. This lab runs on localhost, so practical risk here is lower — the scores describe severity *if* the same bugs shipped publicly. Every score is computed with `exploits/cvss_calc.py` and asserted in CI-style checks.

---

## Finding deep-dives

### #01 — SQL Injection (Critical · CVSS 9.8)

The login handler built the SQL query with an f-string, so the username went straight into the statement. Payload `admin' -- ` (trailing space matters for SQLite) comments out the password check and returns a **302 → /dashboard** as `admin` with an empty password.

```python
# vulnerable
query = f"SELECT ... WHERE username = '{username}' AND password = '{pw_hash}'"
```

```python
# fixed
cur.execute("SELECT ... WHERE username = ?", (username,))
```

**Impact:** passwordless access to any account, full account takeover, a foothold for reading the database.  
**Fix:** parameterized queries (and bcrypt verify after fetch).

---

### #02 — Unsalted MD5 passwords (Medium · CVSS 5.9 · AC:H)

Passwords were stored as raw MD5 hex digests with no salt. A database dump + tiny dictionary cracked all three seed accounts instantly (`SuperSecret123`, `password1`, `qwerty`).

CVSS uses **AC:H** because exploitation needs prior DB access (e.g. via #01) — the note and the vector stay consistent (base **5.9**).

**Fix:** bcrypt with `gensalt(rounds=12)` at rest; `checkpw` at login.

---

### #03 — No brute-force protection (Medium · CVSS 5.9)

The vulnerable app accepted unlimited attempts. A 60-password script hit the real admin password on attempt **15** at ~**25,700 attempts/min**, with **zero** HTTP 429s.

The fixed app uses progressive delay + soft-lock keyed on **account + IP**, and IP is taken **only** from `request.remote_addr` (never from client-controlled `X-Forwarded-For`). Behind a real reverse proxy you would use Werkzeug `ProxyFix(x_for=N)` with an explicit trusted hop count — blindly trusting XFF is how rate limits die.

**Retest (fixed, varying XFF every request):** `{200: 9, 429: 51}`, login **False**.

---

### #04 — Username enumeration (Low · CVSS 5.3)

Vulnerable responses leaked account existence (`Yanlis sifre` vs `Bele istifadeci yoxdur`) and sometimes raw SQL errors. The fixed app returns one generic message for wrong password, unknown user, **and** soft-lock.

A subtler bug remained at first: an *invalid* dummy bcrypt hash made nonexistent users fail in ~3 ms while real users took ~300 ms. That is fixed with a **valid** cost-12 dummy hash so `checkpw` always does real work.

**Timing retest (n=30):** existing mean **240.7 ms** vs nonexistent **240.1 ms** (gap **0.6 ms**, ratio **1.00×**).

---

### #05 — Misconfiguration / debug RCE (Critical · CVSS 9.8)

Hardcoded `SECRET_KEY='dev-secret-123'`, cookies without HttpOnly/SameSite/Secure, no CSRF, and `debug=True` (Werkzeug interactive debugger → **RCE**). Availability is **A:H** in CVSS because of that RCE path.

PoC: forge a session cookie with the known secret and `GET /dashboard` as `admin` with **no login**. Fixed build: random/env secret, HttpOnly + SameSite=Lax, CSRF required, `debug=False`.

---

## Before vs after (retest highlights)

All numbers below come from real local runs (see `evidence/http/`).

| Check | Vulnerable (`:5001`) | Fixed (`:5002`) |
|-------|----------------------|-----------------|
| SQLi `admin' -- ` | **302 → dashboard** as admin | **200**, generic error, no bypass |
| Brute-force (60 tries) | ~25.7k/min, cracked in 15 | ~201/min, **51× 429**, login failed |
| Brute-force + changing `X-Forwarded-For` | n/a (no limit) | still **51× 429**, login failed |
| Enum messages | Different per case | Identical body (+ identical 429 under lock) |
| Enum timing (n=30) | (not applicable) | 240.7 ms vs 240.1 ms (gap 0.6 ms) |
| Real user: 2 typos then correct | — | **Success** (not locked) |
| Forged session (old secret) | **200** as admin | **302 → /login** |
| CSRF missing | accepted | **400** |

<details>
<summary>Sample evidence snippet — timing (click to expand)</summary>

```text
existing  (admin): n=30  mean=240.7ms  median=239.3ms
nonexist  (...):   n=30  mean=240.1ms  median=239.3ms
mean gap = 0.6ms   mean ratio = 1.00x
timing-safe: True
```

</details>

---

## Thinking section — stopping 1,000 passwords/min without locking a user who mistypes twice

Hard account lockout is a blunt instrument: an attacker who only needs the username can DoS every real user. Prefer layered controls:

1. **Rate limit on account + IP** (and a global per-account ceiling) so one noisy IP cannot lock a victim everywhere, while the account is still protected per source.  
2. **Progressive / exponential delay** after N failures (here: free for the first 5, then 0.5s → 8s) instead of an immediate hard lock.  
3. **CAPTCHA only after the threshold** — honest users never see it for two typos.  
4. Soft temporary lock + email alert; trusted-device cookies so known browsers stay usable.  
5. IP reputation / credential-stuffing detection across accounts.  
6. **MFA** and breached-password checks (e.g. HIBP k-anonymity).  
7. Logging and alerting on anomalous attempt rates.

**Why two typos never trip the gate:** the lab threshold is 5 failures in 15 minutes — two mistakes never reach it. A 1,000/min burst is crushed by delay + soft-lock long before a dictionary finishes. This logic is implemented in `fixed/app.py` and demonstrated by `exploits/05_realuser_fixed.py` vs `exploits/03b_bruteforce_fixed.py`.

---

## Repository structure

```text
nvpl-login-review/
├── vulnerable/          # Intentionally insecure Flask app (port 5001)
│   ├── app.py
│   ├── init_db.py       # Seeds unsalted MD5 users
│   └── templates/
├── fixed/               # Hardened twin (port 5002)
│   ├── app.py
│   ├── init_db.py       # Seeds bcrypt users
│   └── templates/
├── exploits/            # PoCs & retests (localhost only)
│   ├── 01_sqli.sh
│   ├── 02_md5_crack.py
│   ├── 03_bruteforce.py / 03b_…_fixed.py / 03c_xff_bypass.py
│   ├── 04_enum.sh / 04b_timing_enum.py
│   ├── 05_misconfig.py / 05_realuser_fixed.py
│   ├── 06_retest_fixed.py / 06c_enum_lockout_identical.py
│   └── cvss_calc.py
├── evidence/
│   ├── http/            # Captured request/response transcripts
│   └── screenshots/     # Headless Chrome captures
├── report/
│   ├── Nuran_Eliyev_NVPL_Cyber.pdf   # Full PDF report (canonical)
│   └── build_report.py               # WeasyPrint generator
├── requirements.txt            # App + exploit dependencies
├── requirements-report.txt     # PDF / screenshot tooling
├── LICENSE
├── SECURITY.md
└── README.md
```

---

## Setup

```bash
git clone <your-fork-or-repo-url> nvpl-login-review
cd nvpl-login-review

python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Optional — only if you want to rebuild the PDF or recapture screenshots:
# pip install -r requirements-report.txt
```

Seed databases (creates local `*.db` files; they are gitignored):

```bash
python vulnerable/init_db.py
python fixed/init_db.py
```

**Seed accounts** (both builds):

| Username | Password | Role |
|----------|----------|------|
| `admin` | `SuperSecret123` | admin |
| `nuran` | `password1` | user |
| `test` | `qwerty` | user |

---

## Run the apps

```bash
# Terminal A — vulnerable lab (debug ON on purpose)
python vulnerable/app.py          # http://127.0.0.1:5001

# Terminal B — fixed / hardened
python fixed/app.py               # http://127.0.0.1:5002

# Timing retests that clear in-memory limits need:
# NVPL_LAB_RESET=1 python fixed/app.py
```

---

## Run the exploits

```bash
# #01 SQL injection
bash exploits/01_sqli.sh

# #02 MD5 crack (needs vulnerable DB seeded)
python exploits/02_md5_crack.py

# #03 Brute-force (vulnerable vs fixed)
python exploits/03_bruteforce.py        http://127.0.0.1:5001 admin 60
python exploits/03b_bruteforce_fixed.py http://127.0.0.1:5002 admin 60
python exploits/03c_xff_bypass.py       http://127.0.0.1:5002 admin 60

# #04 Enumeration + timing
bash exploits/04_enum.sh
NVPL_LAB_RESET=1 python fixed/app.py &   # if not already running with reset
python exploits/04b_timing_enum.py http://127.0.0.1:5002 30

# #05 Misconfig / cookie forgery
python exploits/05_misconfig.py

# Real-user path on fixed build (2 typos, then success)
python exploits/05_realuser_fixed.py http://127.0.0.1:5002

# Bundle retests + CVSS asserts
python exploits/06_retest_fixed.py
python exploits/06c_enum_lockout_identical.py
python exploits/cvss_calc.py
```

Rebuild the PDF (optional):

```bash
pip install -r requirements-report.txt
python report/build_report.py
# → report/Nuran_Eliyev_NVPL_Cyber.pdf
```

---

## Run the tests

The CVSS scores quoted in this repository are checked by tests:

```sh
pip install pytest
python -m pytest -q tests
```

---

## Full PDF report

The complete write-up (scope, methodology, Yer / Təsvir / Sübut / Təsir / Həll findings, evidence, thinking section) is here:

**[`report/Nuran_Eliyev_NVPL_Cyber.pdf`](report/Nuran_Eliyev_NVPL_Cyber.pdf)**

---

## Tech stack

- Python 3.13, Flask, SQLite  
- bcrypt (fixed), MD5 (vulnerable, on purpose)  
- `curl`, Python `requests`, Playwright + Chrome (screenshots)  
- WeasyPrint (PDF)  
- Custom CVSS v3.1 calculator aligned with FIRST.org formulas  

---

## Assignment mapping (NV ProjectLab · 100 pts)

| Criterion | Weight | Where it lives in this repo |
|-----------|--------|-----------------------------|
| Finding vulnerabilities | 30 | `vulnerable/` + `exploits/` + evidence |
| Risk assessment | 20 | CVSS + OWASP table + PDF |
| Fixes | 20 | `fixed/` + before/after retests |
| Thinking section | 15 | README (above) + PDF §8 + `fixed/app.py` |
| Report & ethics | 15 | PDF + this README + `SECURITY.md` |

---

## Credits

Built by **Nuran Eliyev** for the **NV ProjectLab** Cybersecurity admission track  
([nvstudio.online](https://nvstudio.online) · agency.nvstudio@gmail.com).

MIT licensed — see [`LICENSE`](LICENSE). Lab code only; stay on localhost.

