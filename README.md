# SSH Honeypot
SSH Honeypot that gathers attempted creds, IP addresses and client versions.
The SSH server will either issue a warning, or drop the attacker into a fake shell.

## Loot File Format
The logging writes to an SQLite database at `db/honeypot.db`. The database and tables are created automatically on first run.

- `Login` — every authentication attempt: username, password, auth method (`password`, `publickey`, `keyboard-interactive`), client version, public key and fingerprint.
- `Session` — one row per SSH session: IP, port, username, auth method, client version, persona, start/end timestamps.
- `Command` — commands entered in the fake shell (or sent as a raw SSH command) with emulated response.
- `Artifact` — URLs, domains, IPs and base64 payloads extracted from attacker commands.

## Fake Shell
The fake shell emulates OS responses for common bot commands using one of several deterministic personas (Debian/Ubuntu/Alpine/CentOS, x86_64/aarch64, with or without GPU). Enable logging of commands with the `-C` flag.

## Running with Docker
```sh
docker compose up -d --build
```

Connections to host port 22 are forwarded to the container on port 2222. The database is stored in `app/db/`, the host key in `app/keys/id_rsa` (generated on first start if missing).

Run without Docker:
```sh
cd app
go build -o server ./cmd/honeypot
./server fakeshell -p 2222 -k keys/id_rsa -C
```

## Flags
| Flag | Description |
| --- | --- |
| `-p, --port` | Local port to listen on (default 22) |
| `-i, --interface` | Interface address (default 0.0.0.0) |
| `-k, --key` | Host private key path, generated if missing |
| `-f, --fingerprint` | SSH server version string |
| `-d, --db` | SQLite database path (default `db/honeypot.db`) |
| `-H, --hostname` | Hostname for fake shell (`fakeshell`) |
| `-C, --logcmd` | Log commands in fake shell (`fakeshell`) |
| `-m, --message` | Warning message (`warn`) |

## Database Viewer
Open `viewer/index.html` in a browser, then select your `honeypot.db` file to view and filter logins, commands, sessions, artifacts and per-session console transcripts.
