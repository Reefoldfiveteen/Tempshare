# TempShare

TempShare is a small temporary file-sharing web app written in Python's standard library. Registered users verify their email with a one-time code during registration, upload files in chunks, and share expiring download links.

## Features

- Email registration with OTP verification
- Login with email or username
- Chunked uploads for larger files
- Expiring share links: 1 hour, 24 hours, 3 days, or 7 days
- Optional file password and download limits
- Registered-user-only links by default, with an optional public link
- Admin panel for users, uploads, cleanup, and password resets
- SQLite storage with uploaded files kept outside the web root

## Run locally

```bash
python3 app.py setup-admin
TEMPSHARE_HOST=127.0.0.1 TEMPSHARE_PORT=8088 TEMPSHARE_DATA_DIR=./data python3 app.py
```

For OTP email, configure SMTP with environment variables or an env file:

```bash
TEMPSHARE_SMTP_HOST=smtp.gmail.com
TEMPSHARE_SMTP_PORT=587
TEMPSHARE_SMTP_USERNAME=your-email@example.com
TEMPSHARE_SMTP_PASSWORD=your-app-password
TEMPSHARE_SMTP_FROM=TempShare <your-email@example.com>
TEMPSHARE_SMTP_TLS=1
```

Do not commit real SMTP passwords, databases, uploaded files, or local env files.

## Tests

```bash
python3 test_local.py
python3 test_admin_local.py
python3 test_otp_local.py
```

## Deployment notes

The included `tempshare.service` is a systemd unit template for running the app as a dedicated service user behind a reverse proxy or tunnel. Adjust paths, data directory, and limits for your server before use.
