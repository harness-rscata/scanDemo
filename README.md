# AeroFuel Logistics – vulnerable demo application

A small Flask + SQLite web app with a fictional aviation-fuel brand (not any real company).
It contains **one intentional critical vulnerability class** so you can demo a scanner finding it,
fix it, and show the finding disappear on re-scan.

> For local / isolated lab use only. Do not expose to the internet.

## Run

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:5000
```

The database is recreated on every start.

## The vulnerability: SQL Injection (CWE-89, OWASP A03:2021)

| Location | Parameter | Effect |
|---|---|---|
| `POST /login` | `username`, `password` | Authentication bypass |
| `GET /orders?q=` | `q` | UNION-based data extraction (also error-based) |

Verbose database errors are echoed to the page, which helps scanners confirm it.

### Manual proof
- Login bypass: username `admin' --` with any password.
- Data extraction (after signing in), `q` =
  `' UNION SELECT username, password, role, api_key, id, full_name FROM users --`

## Scanning ideas
- OWASP ZAP baseline/active scan (needs an authenticated context for `/orders`; `/login` is unauthenticated)
- `sqlmap -u "http://127.0.0.1:5000/login" --data "username=a&password=b" --batch`
- Harness STO with ZAP/Semgrep/Bandit/etc. – Semgrep and Bandit flag the string-built SQL statically.

## The fix
Both vulnerable queries in `app.py` are tagged `# VULNERABLE` with the corrected parameterized
version in a `# FIX:` comment right below. Swap them, restart, and re-scan.
Optional follow-ups the scanner may also report as lower severity: hard-coded `secret_key`,
plaintext passwords, missing security headers, verbose DB errors.
