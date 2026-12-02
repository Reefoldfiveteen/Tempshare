# TempShare

TempShare is a small temporary file-sharing web app written in Python's standard library. Registered users verify their email with a one-time code during registration, upload files in chunks, and share expiring download links.

Repository: https://github.com/Reefoldfiveteen/Tempshare

## Features

- Email registration with OTP verification
- Login with email or username
- Chunked uploads for larger files
- Expiring share links: 1 hour, 24 hours, 3 days, or 7 days
- Optional file password and download limits
- Registered-user-only links by default, with an optional public link
- User file history, including expired, deleted, and maxed-out files
- Admin panel for users, uploads, cleanup, password resets, and file expiry changes
- Admin can make an active file permanent or reset its duration
- SQLite storage with uploaded files kept outside the web root

## Requirements

- Python 3.10 or newer
- Git
- A writable data directory
- SMTP account for registration OTP emails
- Optional: systemd for production service management
- Optional: Cloudflare Tunnel, Nginx, Caddy, or another reverse proxy for HTTPS access

TempShare has no third-party Python dependencies. You do not need to run `pip install`.

## Quick install for local use

Clone the repository:

```bash
git clone https://github.com/Reefoldfiveteen/Tempshare.git
cd Tempshare
```

Create the first admin account. Run `setup-admin` with the same data directory that the server will use:

```bash
TEMPSHARE_DATA_DIR=./data python3 app.py setup-admin
```

The command prints the initial admin password once. Save it somewhere safe. The admin username is:

```text
admin
```

Start TempShare locally:

```bash
TEMPSHARE_HOST=127.0.0.1 TEMPSHARE_PORT=8088 TEMPSHARE_DATA_DIR=./data python3 app.py
```

Open:

```text
http://127.0.0.1:8088
```

Login with username `admin` and the password printed by `setup-admin`. Change the admin password from the admin panel after the first login.

## Configure SMTP for OTP registration

Registration OTP emails require SMTP. Without SMTP, users cannot finish email verification.

You can configure SMTP with environment variables:

```bash
export TEMPSHARE_SMTP_HOST=smtp.gmail.com
export TEMPSHARE_SMTP_PORT=587
export TEMPSHARE_SMTP_USERNAME=your-email@example.com
export TEMPSHARE_SMTP_PASSWORD=your-app-password
export TEMPSHARE_SMTP_FROM="TempShare <your-email@example.com>"
export TEMPSHARE_SMTP_TLS=1
TEMPSHARE_DATA_DIR=./data python3 app.py
```

For Gmail, use a Google App Password, not your normal Google account password. Create it from your Google Account security settings, then use that app password as `TEMPSHARE_SMTP_PASSWORD`.

For production, TempShare can also read SMTP settings from an env file. The default path is:

```text
/etc/tempshare/smtp.env
```

Example `/etc/tempshare/smtp.env`:

```bash
TEMPSHARE_SMTP_HOST=smtp.gmail.com
TEMPSHARE_SMTP_PORT=587
TEMPSHARE_SMTP_USERNAME=your-email@example.com
TEMPSHARE_SMTP_PASSWORD=your-app-password
TEMPSHARE_SMTP_FROM=TempShare <your-email@example.com>
TEMPSHARE_SMTP_TLS=1
```

Protect the SMTP env file because it contains a password:

```bash
sudo chown root:tempshare /etc/tempshare/smtp.env
sudo chmod 640 /etc/tempshare/smtp.env
```

Do not commit real SMTP passwords, databases, uploaded files, or local env files to Git.

## Production install on Ubuntu/Debian with systemd

Install Git and Python:

```bash
sudo apt update
sudo apt install -y git python3
```

Create a dedicated service user and directories:

```bash
sudo useradd --system --home /var/lib/tempshare --shell /usr/sbin/nologin tempshare
sudo mkdir -p /opt/tempshare /var/lib/tempshare /etc/tempshare
sudo chown -R tempshare:tempshare /var/lib/tempshare
```

Clone TempShare into `/opt/tempshare`:

```bash
sudo git clone https://github.com/Reefoldfiveteen/Tempshare.git /opt/tempshare
sudo chown -R root:root /opt/tempshare
```

Create the SMTP env file:

```bash
sudo tee /etc/tempshare/smtp.env >/dev/null <<'EOF'
TEMPSHARE_SMTP_HOST=smtp.gmail.com
TEMPSHARE_SMTP_PORT=587
TEMPSHARE_SMTP_USERNAME=your-email@example.com
TEMPSHARE_SMTP_PASSWORD=your-app-password
TEMPSHARE_SMTP_FROM=TempShare <your-email@example.com>
TEMPSHARE_SMTP_TLS=1
EOF
sudo chown root:tempshare /etc/tempshare/smtp.env
sudo chmod 640 /etc/tempshare/smtp.env
```

Create the first admin account as the `tempshare` service user:

```bash
sudo -u tempshare env TEMPSHARE_DATA_DIR=/var/lib/tempshare python3 /opt/tempshare/app.py setup-admin | sudo tee /root/tempshare-admin-initial-password.txt >/dev/null
sudo chmod 600 /root/tempshare-admin-initial-password.txt
```

Read the initial admin password:

```bash
sudo cat /root/tempshare-admin-initial-password.txt
```

Install and start the systemd service:

```bash
sudo cp /opt/tempshare/tempshare.service /etc/systemd/system/tempshare.service
sudo systemctl daemon-reload
sudo systemctl enable --now tempshare
sudo systemctl status tempshare
```

Check the local health endpoint:

```bash
curl http://127.0.0.1:8088/healthz
```

Expected response:

```json
{"ok": true}
```

After the first admin login, change the admin password in the admin panel, then delete the initial password file:

```bash
sudo rm /root/tempshare-admin-initial-password.txt
```

## Publish with Cloudflare Tunnel

Keep TempShare bound to `127.0.0.1:8088` and publish it through a tunnel or reverse proxy. Do not expose port `8088` directly to the internet.

Install `cloudflared` using Cloudflare's package instructions for your operating system, then log in:

```bash
cloudflared tunnel login
```

Create a tunnel and route your hostname to it:

```bash
cloudflared tunnel create tempshare
cloudflared tunnel route dns tempshare tempshare.example.com
```

Create `/etc/cloudflared/config.yml`:

```yaml
tunnel: <tunnel-id>
credentials-file: /root/.cloudflared/<tunnel-id>.json

ingress:
  - hostname: tempshare.example.com
    service: http://127.0.0.1:8088
  - service: http_status:404
```

Run the tunnel as a service:

```bash
sudo cloudflared service install
sudo systemctl enable --now cloudflared
```

Replace `tempshare.example.com` with your real hostname. After DNS propagates, open:

```text
https://tempshare.example.com
```

## Publish with a reverse proxy

If you use Nginx, Caddy, Apache, or another reverse proxy, proxy HTTPS traffic to the local TempShare service:

```text
http://127.0.0.1:8088
```

Make sure your proxy allows request bodies large enough for TempShare chunks. TempShare uploads in chunks, but the proxy should still allow at least the configured chunk size. The default chunk size is 8 MiB.

## Configuration

TempShare is configured with environment variables:

| Variable | Default | Description |
| --- | ---: | --- |
| `TEMPSHARE_HOST` | `127.0.0.1` | Interface to bind |
| `TEMPSHARE_PORT` | `8088` | HTTP port |
| `TEMPSHARE_DATA_DIR` | `/var/lib/tempshare` | Database, uploaded files, and temporary chunks |
| `TEMPSHARE_MAX_FILE_BYTES` | `262144000` | Maximum size per uploaded file |
| `TEMPSHARE_MAX_STORAGE_BYTES` | `16106127360` | Maximum total storage for active uploads |
| `TEMPSHARE_CHUNK_BYTES` | `8388608` | Upload chunk size |
| `TEMPSHARE_UPLOADS_PER_IP_HOUR` | `5` | Upload starts allowed per IP per hour |
| `TEMPSHARE_UPLOAD_BYTES_PER_IP_HOUR` | `1073741824` | Upload bytes allowed per IP per hour |
| `TEMPSHARE_INCOMPLETE_TTL_SECONDS` | `3600` | Time before incomplete uploads expire |
| `TEMPSHARE_SESSION_TTL_SECONDS` | `43200` | Login session lifetime |
| `TEMPSHARE_SMTP_ENV_FILE` | `/etc/tempshare/smtp.env` | SMTP env file path |
| `TEMPSHARE_SMTP_HOST` | empty | SMTP server host |
| `TEMPSHARE_SMTP_PORT` | `587` | SMTP server port |
| `TEMPSHARE_SMTP_USERNAME` | empty | SMTP username |
| `TEMPSHARE_SMTP_PASSWORD` | empty | SMTP password or app password |
| `TEMPSHARE_SMTP_FROM` | empty | Email From value |
| `TEMPSHARE_SMTP_TLS` | `1` | Use STARTTLS when set to `1` |

The included `tempshare.service` already sets the main production values. Edit `/etc/systemd/system/tempshare.service` if you need different limits, then run:

```bash
sudo systemctl daemon-reload
sudo systemctl restart tempshare
```

## Data layout

With the default production settings, TempShare stores data here:

```text
/var/lib/tempshare/
  tempshare.sqlite3
  files/
  tmp/
```

- `tempshare.sqlite3` contains users, sessions, OTP records, upload metadata, and file history.
- `files/` contains completed uploaded files under random names.
- `tmp/` contains incomplete upload chunks.

Expired, deleted, and maxed-out files are removed from `files/`, but their metadata remains in SQLite so users and admins can still see file history.

## Update

Back up the data directory first, then pull the latest code and restart the service:

```bash
sudo systemctl stop tempshare
sudo cp -a /var/lib/tempshare /var/lib/tempshare.backup-$(date +%Y%m%d-%H%M%S)
cd /opt/tempshare
sudo git pull
sudo systemctl start tempshare
curl http://127.0.0.1:8088/healthz
```

## Backup and restore

Back up both the SQLite database and uploaded files. A simple backup is:

```bash
sudo systemctl stop tempshare
sudo tar -czf tempshare-backup.tar.gz -C /var/lib tempshare
sudo systemctl start tempshare
```

Restore by stopping the service, replacing `/var/lib/tempshare` with the backup contents, fixing ownership, and starting the service again:

```bash
sudo systemctl stop tempshare
sudo rm -rf /var/lib/tempshare
sudo tar -xzf tempshare-backup.tar.gz -C /var/lib
sudo chown -R tempshare:tempshare /var/lib/tempshare
sudo systemctl start tempshare
```

Backups contain user-uploaded files and account metadata. Store them securely.

## Tests

Run the local tests from the repository directory:

```bash
python3 test_otp_local.py
python3 test_admin_local.py
```

The tests start local TempShare instances on temporary ports and use temporary data directories.

## Troubleshooting

### OTP email is not sent

Check that SMTP is configured and that the service user can read the SMTP env file:

```bash
sudo ls -l /etc/tempshare/smtp.env
sudo systemctl status tempshare
sudo journalctl -u tempshare -n 100 --no-pager
```

For Gmail, confirm that `TEMPSHARE_SMTP_PASSWORD` is a Google App Password.

### `setup-admin` prints nothing or exits with code 3

An admin account already exists in that data directory. Use the existing admin password, or restore from backup. TempShare does not print existing passwords because passwords are stored as one-way hashes.

### The site returns 502 through the tunnel or proxy

Check that TempShare is running locally:

```bash
sudo systemctl status tempshare
curl http://127.0.0.1:8088/healthz
```

If the health check fails, inspect the service logs:

```bash
sudo journalctl -u tempshare -n 100 --no-pager
```

### Permission denied for the data directory

The service user must own the data directory:

```bash
sudo chown -R tempshare:tempshare /var/lib/tempshare
sudo systemctl restart tempshare
```

## Security notes

- Run TempShare behind HTTPS.
- Keep the app bound to localhost unless you have a specific reason to expose it directly.
- Change the initial admin password after first login.
- User passwords are stored as one-way scrypt hashes. Admins can reset user passwords, but cannot view original passwords.
- Keep `/etc/tempshare/smtp.env` readable only by root and the `tempshare` group.
- Do not commit `.env` files, SMTP passwords, SQLite databases, uploaded files, or backups to Git.
