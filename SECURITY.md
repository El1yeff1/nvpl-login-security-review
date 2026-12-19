# Security Policy

## This repository is an educational security lab

The `vulnerable/` application is **intentionally insecure**. It exists so that
SQL injection, weak password hashing, brute-force, username enumeration, and
misconfiguration can be demonstrated and fixed.

### Rules

1. Run both apps **only on localhost** (`127.0.0.1`). They bind to loopback by design.
2. **Do not** deploy `vulnerable/` (or even `fixed/` as-is) to the internet or any shared host.
3. **Do not** point the exploit scripts at any system you do not own and have explicit permission to test.
4. The hardcoded `SECRET_KEY` in `vulnerable/app.py` is deliberate for Finding #05 — never reuse it.

### Reporting issues in *this* lab code

If you find a bug in the **fixed** build that weakens a claimed mitigation (for example a new enumeration side-channel), open a GitHub issue with steps to reproduce on localhost. Please do not file “the vulnerable app is insecure” reports — that is the point of the lab.

### Real-world vulnerability disclosure

This project is not a product. For unrelated security issues in third-party software, follow that vendor’s disclosure process.

