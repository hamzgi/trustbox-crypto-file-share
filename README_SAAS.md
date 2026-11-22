# TrustBox Workspace

TrustBox Workspace is an invitation-only, single-organization file-sharing application. Members sign in, upload files, select coworkers who can access them, and revoke that access later. Administrators create one-time invitations and can disable accounts.

The existing Alice/Bob demo remains available through `README.md`. Workspace runs as a separate FastAPI app.

## Local setup

Install the project dependencies from the repository root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Windows PowerShell uses the same setup with its virtual-environment interpreter:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create the first administrator. The command asks for the password without echoing it:

```bash
.venv/bin/python -m trustbox.saas_admin --data-dir ./var/trustbox
```

On Windows, run the same administrator setup command with:

```powershell
.\.venv\Scripts\python.exe -m trustbox.saas_admin --data-dir .\var\trustbox
```

For local HTTP development, run the app with HTTP cookies enabled:

```bash
.venv/bin/python -m trustbox.saas_app --data-dir ./var/trustbox --host 127.0.0.1 --port 8200 --allow-http-cookies
```

Open `http://127.0.0.1:8200`. The administrator can invite members from **사용자 관리**. The invite link expires after 72 hours and can be redeemed once. Administrators can also issue a one-time password reset link that expires after one hour and invalidates the member's existing sessions. Share either link through an approved company channel.

For a local Windows session, start the app in a separate PowerShell window:

```powershell
.\.venv\Scripts\python.exe -m trustbox.saas_app --data-dir .\var\trustbox --host 127.0.0.1 --port 8200 --allow-http-cookies
```

## Data and encryption

The data directory contains `trustbox.sqlite3`, `encrypted-files/`, `upload-temp/`, and `master.key`. File contents are encrypted with a random per-file AES-256-GCM key. The service wraps each file key with an AES-256-GCM master key. Passwords use Argon2id. Sessions use random, server-validated cookies, and state-changing forms require CSRF tokens. Uploaded filenames are sanitized, and downloads are sent as attachments. Multipart uploads can be spooled briefly as plaintext under the private `upload-temp/` directory before encryption, so protect the machine and its temporary storage as well. The administrator audit page shows recent sign-in, invitation, file, and access-change events.

Back up the database, encrypted files, and master key together while the service is stopped. Restoring only the database or encrypted files will not restore access to existing file contents. Protect the master key separately from routine database backups. If the data directory and its key are both exposed, at-rest encryption does not protect those files from the person who obtained them.

## Internal deployment

Terminate TLS at a trusted reverse proxy and keep the application reachable only through that proxy. Use a durable, access-controlled data volume. Configure the public URL and allowed host names:

```bash
export TRUSTBOX_DATA_DIR=/srv/trustbox
export TRUSTBOX_PUBLIC_URL=https://files.example.internal
export TRUSTBOX_ALLOWED_HOSTS=files.example.internal
.venv/bin/python -m trustbox.saas_admin --data-dir "$TRUSTBOX_DATA_DIR"
.venv/bin/python -m trustbox.saas_app --data-dir "$TRUSTBOX_DATA_DIR" --host 127.0.0.1 --port 8200
```

Keep the default secure cookie behavior in deployment. The app sets HTTP security headers, rejects unlisted hosts, rate-limits repeated sign-in failures, and never serves stored files inline. Configure the reverse proxy to redact invitation and password-reset tokens from access logs, since these one-time links are bearer credentials.

This first Workspace release is a deployable single-instance pilot. It uses SQLite and a local encrypted-file volume. Administrators can review recent application audit events, but the log is not an immutable, centrally retained company audit record. It does not yet integrate company SSO, MFA, a cloud KMS, managed object storage, or malware scanning. Before using it for company-wide production data, connect the company's identity provider, move file keys into a KMS, use managed database/object storage, and add monitoring, tamper-resistant audit retention, malware scanning, and tested disaster recovery. Server-managed encryption means the service can decrypt a file for an authorized download.

Configure the reverse proxy to reject request bodies larger than 27 MiB so the 25 MiB application file limit also bounds temporary multipart upload storage. Disable proxy request-body buffering or keep its temporary body files on an equally protected encrypted volume.

## Tests

Run the full suite from the repository root:

```bash
.venv/bin/python -m pytest -q
```
