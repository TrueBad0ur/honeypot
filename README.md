# SSH Honeypot

Multi-service honeypot: fake SSH shell plus emulated **Ollama**, **Docker Engine API**, **Jenkins** and **Kubernetes (API + kubelet)** services, with per-service JSONL logs and a built-in HTTPS log viewer.

All services emulate plausible responses and record attacker requests. Nothing submitted by an attacker is executed, downloaded or written outside the honeypot's own log files.

## Services and ports

| Service | Host port (compose) | Container port | Emulated endpoints |
| --- | --- | --- | --- |
| SSH | 22 | 2222 | Fake shell with personas; captures password, public key and keyboard-interactive auth |
| Ollama API | 11434 | 11434 | `/api/tags`, `/api/version`, `/api/ps`, `/api/generate`, `/api/chat`, `/api/pull`, `/api/create`, `/api/push`, `/api/show`, `/api/blobs/{digest}`, `/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/v1/messages`, `/v1/embeddings`, `/api/embed` |
| Docker Engine API | 2375 | 2375 | `/_ping`, `/version`, `/info`, `/system/df`, `/containers/{json,create,start,stop,logs,stats,top,exec,archive}`, `/images/{json,create,search}`, `/build`, `/networks`, `/volumes`, `/secrets`, `/swarm`, `/auth` |
| Jenkins | 8080 | 8080 | `/`, `/login`, `/j_spring_security_check`, `GET/POST /script`, `POST /scriptText`, `/crumbIssuer/api/json`, `/api/json`, `/computer/api/json`, `/queue/api/json`, `/pluginManager/api/json`, `/job/*`, `/user/*`; URL-encoded `script=` decoded before logging |
| Kubernetes API | 6443 | 6443 | HTTPS self-signed: `/version`, `/api`, `/apis`, `/apis/{group}/{version}`, `/openapi/*`, `/api/v1/{pods,secrets,namespaces,nodes,serviceaccounts,configmaps}`, serviceaccount token requests, RBAC/deployments, `POST/PUT/PATCH/DELETE` |
| Kubelet | 10250 | 10250 | HTTPS self-signed: `/pods`, `/runningpods/`, `/configz`, `/metrics`, `/metrics/{probes,cadvisor}`, `/stats/*`, `/healthz`, `/exec/{ns}/{pod}/{container}?command=...`, legacy `/run/{ns}/{pod}/{container}` (form `cmd=`), `/containerLogs/...` |
| Log viewer | 5 | 8443 | HTTPS self-signed, HTTP Basic Auth (`VIEWER_USER` / `VIEWER_PASSWORD`) |

SSH, Ollama, Docker and Jenkins listen on plain TCP/HTTP; Kubernetes API and kubelet use self-signed TLS so TLS-aware scanners get a valid handshake. Ports can be changed or disabled (`0`) with `--ollama-port`, `--docker-port`, `--jenkins-port`, `--kube-api-port`, `--kubelet-port`, `--viewer-port`.

## Data layout

Host paths when running with Docker (mounted into `/project`):

- `app/db/` — SQLite database `honeypot.db` (+ `-wal`, `-shm`) with tables `Login`, `Session`, `Command`, `Artifact`; automatic consistent backups `honeypot-db-<unixts>.db` via `VACUUM INTO`, last 10 kept (triggered every 15 MB growth).
- `app/keys/` — SSH host key `id_rsa` (Ed25519, generated on first start if missing), `viewer.crt`/`viewer.key` and `kubernetes.crt`/`kubernetes.key` self-signed TLS certificates.
- `app/logs/` — one JSONL file per service:
  - `ssh.jsonl` — auth attempts and fake-shell commands
  - `ollama.jsonl` — Ollama API requests
  - `docker.jsonl` — Docker API requests
  - `jenkins.jsonl` — Jenkins requests
  - `kubernetes.jsonl` — Kubernetes API and kubelet requests

Every JSONL file rotates at 16 MB, keeping 3 backups. Each line is one JSON event: `time`, `service`, `remote_ip` (IP only, no client source port), `protocol`, `method`, `path`, `status`, `headers` (User-Agent, Authorization, Content-Type, Host, X-Forwarded-For, X-Api-Key, Cookie, Accept), `body` (up to 64 KB), `response` (up to 8 KB), extracted `artifacts` (URLs, domains, IPs, base64 payloads including URLs decoded from base64, SSH public keys, crypto wallets) and `extra` fields (SSH session id, client version, persona, username, Docker image/cmd/binds/privileged, Jenkins credentials, kubelet command).

## Web viewer (HTTPS on port 5)

Open `https://<server-ip>:5/`, accept the self-signed certificate, and log in with `VIEWER_USER` / `VIEWER_PASSWORD`.

Features:
- service filter: All / SSH / Ollama / Docker API / Jenkins / Kubernetes
- date range (`From` / `To` in local browser time)
- remote IP filter
- full-text search over method, path/command, body and response
- limit selector (100–2000) and optional 10-second auto-refresh
- expandable details per event: request body, emulated response, headers, extracted artifacts, extra fields

The viewer reads directly from the per-service JSONL logs; no database import is needed.

## Running with Docker Compose

Create `.env` next to `docker-compose.yml` (not committed):

```sh
VIEWER_USER=admin
VIEWER_PASSWORD=change-me-please
```

Then:

```sh
docker compose up -d --build
```

Compose publishes host ports `22`, `11434`, `2375`, `8080`, `6443`, `10250` and `5` (viewer), and mounts `app/db/`, `app/keys/`, `app/logs/`.

The container runs as UID `1000`; when creating the mounted directories manually on the host, make sure they are writable by that UID (`chown -R 1000:1000 app/db app/keys app/logs`).

## Local build and run

Requires Go 1.27+ and a C compiler (CGO is used by `go-sqlite3`):

```sh
cd app
CGO_ENABLED=1 go build -o server ./cmd/honeypot
VIEWER_PASSWORD=change-me ./server fakeshell -p 2222 -k keys/id_rsa -C
```

Defaults: Ollama `11434`, Docker `2375`, Jenkins `8080`, Kubernetes API `6443`, kubelet `10250`, viewer `8443` (map to host port 5 in Docker).

## Flags

| Flag | Description |
| --- | --- |
| `-p, --port` | SSH port (default 22) |
| `-i, --interface` | Bind address (default 0.0.0.0) |
| `-k, --key` | SSH host private key path, generated if missing |
| `-f, --fingerprint` | SSH server version string |
| `-d, --db` | SQLite database path (default `db/honeypot.db`) |
| `--logs-dir` | Per-service JSONL log directory (default `logs`) |
| `--cert-dir` | Self-signed TLS certificate directory (default `keys`) |
| `--ollama-port` | Ollama API port (default 11434, `0` disables) |
| `--docker-port` | Docker API port (default 2375, `0` disables) |
| `--jenkins-port` | Jenkins port (default 8080, `0` disables) |
| `--kube-api-port` | Kubernetes API port (default 6443, `0` disables) |
| `--kubelet-port` | Kubelet port (default 10250, `0` disables) |
| `--viewer-port` | HTTPS viewer port (default 8443, `0` disables) |
| `--viewer-user` | Viewer basic auth user (or `VIEWER_USER`, default `admin`) |
| `--viewer-pass` | Viewer basic auth password (or `VIEWER_PASSWORD`, required) |
| `-H, --hostname` | Hostname for fake shell (`fakeshell`) |
| `-C, --logcmd` | Log fake-shell commands to SQLite and `ssh.jsonl` (`fakeshell`) |
| `-m, --message` | Warning message after authentication (`warn`) |

## Fake shell (SSH)

- Deterministic persona per SSH session: Debian 12 x64, Ubuntu 22 x64, Alpine 3.19 arm64, CentOS 7 x64 + NVIDIA, Ubuntu 20 x64 + NVIDIA.
- Emulates bot-relevant commands (`uname` with flags, `cat /etc/*`, `/proc/*`, `/sys/*`, `free`, `df`, `lscpu`, `lspci`, `nvidia-smi` incl. GPU query pipelines, `systemd-detect-virt`, `crontab`, `ps`, `ss`, `ip`, `wget`/`curl` with real URL/`-O`/quiet flags, `sudo`/`sh -c`, write-tests, `busybox` and more).
- Shell parsing supports `;`, `&&`, `||`, pipes `|` with `grep`/`egrep`/`awk`/`head`/`tail`/`cut`/`tr`/`sort`/`uniq`/`wc`/`sed`/`base64 -d`, redirections, `echo -e` hex/octal escapes (e.g. `echo -e "\x6F\x6B"` → `ok`) and recursive `sudo`/`sh -c`/decoded base64 scripts.
- Accepts password, public key and keyboard-interactive auth; records credentials, key fingerprint/authorized key, client version and commands.

## Offline viewer

`viewer/index.html` is the original offline viewer: open it in a browser and select `honeypot.db` to inspect logins, commands, sessions and artifacts directly from the SQLite file.
