# SSH Honeypot

Multi-service honeypot: fake SSH shell plus emulated **Ollama**, **Docker Engine API**, **Jenkins**, **Kubernetes (API + kubelet)**, **etcd**, **ComfyUI**, **Jupyter**, **LiteLLM**, **Astra 6.3 model portal**, **web game captcha**, **RDP**, **Memcached** and **Telnet** services, with per-service JSONL logs, optional GeoIP/ASN enrichment and a built-in HTTPS log viewer.

All services emulate plausible responses and record attacker requests. Nothing submitted by an attacker is executed, downloaded or written outside the honeypot's own state/log files.

![Log viewer dashboard](docs/viewer.png)

_Log viewer dashboard: world map heatmap, per-service stats, game captcha sessions, canary token reuse and grouped SSH/Telnet sessions._

## Services and ports

| Service | Host port (compose) | Container port | Emulated surface |
| --- | --- | --- | --- |
| SSH | 22 | 2222 | Fake shell with stateful per-session virtual FS, personas, SCP/SFTP upload capture, HASSH/banner sniffing |
| Telnet | 23 | 23 | Login prompt, credential capture, fake shell (reuses emulator) |
| Ollama API | 11434 | 11434 | `/api/tags`, `/api/version`, `/api/ps`, `/api/generate`, `/api/chat`, `/api/pull`, `/api/create`, `/api/push`, `/api/show`, `/api/blobs/{digest}`, `/api/embed`, `/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/v1/messages`, `/v1/embeddings`; prompt-aware answers for common probes (exact output, sky color, arithmetic/identity, ping, hello) |
| Docker Engine API | 2375 | 2375 | `/`, `/_ping`, `/version`, `/info`, `/system/df`, `/containers/*`, `/images/*`, `/build`, `/networks`, `/volumes`, `/secrets`, `/swarm`, `/auth` |
| Jenkins | 8080 | 8080 | `/`, `/login`, `/j_spring_security_check`, `GET/POST /script`, `/scriptText`, `/crumbIssuer/api/json`, `/api/json`, `/computer/api/json`, `/queue/api/json`, `/pluginManager/api/json`, `/job/*`, `/user/*`, `/.env*`, `/.git/HEAD`, `/.git-credentials`, `/mcp`, `/sse`, `/messages`, traversal to `/etc/passwd`, `/actuator/health`; URL-encoded `script=` decoded before logging |
| Kubernetes API | 6443 | 6443 | HTTPS self-signed: `/`, `/version`, `/api`, `/apis`, `/apis/{group}/{version}`, `/openapi/*`, `/api/v1/*`, serviceaccounts/token, RBAC/deployments, write verbs, `/mcp`, `/sse`, `/messages` |
| Kubelet HTTPS | 10250 | 10250 | HTTPS self-signed: `/`, `/pods`, `/runningpods/`, `/configz`, `/metrics*`, `/stats/*`, `/healthz`, `/exec/*`, legacy `/run/*`, `/containerLogs/*` |
| Kubelet read-only | 10255 | 10255 | Plain HTTP kubelet emulation (`/`, `/pods`, `/spec/`, `/configz`, `/metrics`, `/run/*`) |
| etcd | 2379 | 2379 | `/`, `/version`, `/health`, `/metrics`, `/v2/members`, `/v2/machines`, `/v2/stats/*`, `/v2/keys/*`, `/v3/kv/*`, `/v3/cluster/member/list`, `/v3/maintenance/status` |
| ComfyUI | 8188 | 8188 | `/system_stats`, `/queue`, `/prompt`, `/history`, `/history/{prompt_id}`, `/jobs*`, `/object_info`, `/models`, `/view`, `/upload/image` |
| Jupyter | 8888 | 8888 | `/login`, `/api`, `/api/kernels*`, `/api/sessions`, `/api/contents*`, `/tree`, `/metrics`, `/mcp`, `/sse`, `/messages`, `/app-ads.txt` |
| LiteLLM | 4000 | 4000 | `/health*`, `/models`, `/v1/models`, `/model/info`, `/key/info`, `/v1/chat/completions`, `/v1/completions`, `/v1/messages`, `/v1/embeddings`, `/v1/responses`, `/mcp`, `/sse`, `/messages`; prompt-aware answers for common probes (exact output, sky color, arithmetic/identity, ping, hello) |
| Astra 6.3 model portal | 3000, 1234, 7860, 8000 | 7860 | Open-access model UI/API: `/`, `/login`, `/api/login` accepts any credentials/token; OpenAI/OpenCode-compatible `/v1/models`, `/v1/chat/completions` (including `stream: true` SSE), `/v1/completions`, `/v1/messages`, `/v1/responses`, `/v1/embeddings`; Ollama-compatible `/api/chat`, `/api/generate`, `/api/tags`; `/api/status` always reports latest `Astra 6.3` as overloaded; prompts and API keys are logged; URLs found in prompts/function code are fetched asynchronously into `app/logs/files/<ip>/` |
| Web game captcha | 80 | 8000 | `/` Pong captcha (win 5 points to unlock `/console`), `/game.js`, `/api/game/start`, `/api/game/partial` (periodic WebM/MP4 partial recording), `/api/game/record` (final WebM/MP4 gameplay + events upload), `/console` and `/console/api/secrets` behind win cookie; RD Web Access paths `/RDWeb/Pages/en-US/login.aspx`, `/RDWeb/Feed/webfeed.aspx`, `/rpc/rpcproxy.dll` |
| RDP | 3389 | 3389 | X.224 Connection Request/Confirm negotiation (`TLS`/`HYBRID`/`RDSTLS`/`RDP`), `mstshash` cookie/username capture, TLS handshake with self-signed `rdp.crt`, post-TLS CredSSP/MCS payload preview and `rdp.jsonl` logging |
| Memcached | 11211 | 11211 | Text protocol: `stats`, `version`, `get/gets`, `set/add/replace/append/prepend/cas`, `delete`, `flush_all` |
| Log viewer | 5 | 8443 | HTTPS self-signed, HTTP Basic Auth (`VIEWER_USER` / `VIEWER_PASSWORD`) |

Ports can be changed or disabled (`0`) with the corresponding `--<service>-port` flag.

## Data layout

Host paths when running with Docker (mounted into `/project`):

- `app/keys/` — SSH host key `id_rsa` (Ed25519, generated on first start if missing), `viewer.crt`/`viewer.key` and `kubernetes.crt`/`kubernetes.key`.
- `app/logs/` — append-only daily files, one per service: `app/logs/YYYY-MM-DD/<service>.jsonl` (`ssh`, `telnet`, `ollama`, `docker`, `jenkins`, `kubernetes`, `etcd`, `comfyui`, `jupyter`, `litellm`, `astra`, `game`, `rdp`, `memcached`, `viewer`).
  - Completed UTC days are automatically archived to `app/logs/archive/YYYY-MM-DD.tar.gz` (tar+gzip with the date directory preserved inside the archive) on startup and hourly; the unpacked day directory is removed only after the archive is written successfully. Existing archives are never overwritten, and the current day plus `app/logs/files/` stay live. Archive growth is tracked externally.
- `app/logs/files/` — payload artifacts: HTTP payloads downloaded by bots under `<remote_ip>/...` with `_downloads.jsonl`, SCP/SFTP uploaded samples under `uploads/<sha256>` (deduplicated by SHA-256, max 64 MiB per file, manifest `uploads/_uploads.jsonl`), and game captcha recordings under `<remote_ip>/game_<unix>_<session>.webm|.mp4` + `.json` (events/snapshots fallback) with `_gameplay.jsonl` manifest; in-progress games keep `<remote_ip>/game_<session>_partial.webm|.mp4|.json` updated every 2s until final upload; upload events carry `extra.stored_file`. Duplicate payload blobs can be hardlinked by SHA-256 to save space.
- `app/geoip/` — optional DB-IP Lite CSV(.gz) files (`*country*.csv.gz`, `*asn*.csv.gz`, free CC BY 4.0 data from db-ip.com). When present, every event is enriched with `country`, `asn` and `as_org` at write time.

Each JSONL line is one JSON event: `time`, `service`, `remote_ip` (IP only), `protocol`, `method`, `path`, `status`, `conn_id`, `seq`, `duration_ms`, `req_bytes`, `resp_bytes`, `fingerprint`, `country`/`asn`/`as_org`, `headers` (all request headers up to 16 KB), `body` (up to 64 KB), `response` (up to 8 KB), extracted `artifacts` and `extra` fields.

Artifact types: `url`, `domain`, `ip` (IPv4/IPv6), `base64`, `decoded_script`, `ssh_key`, `private_key`, `wallet`, `jwt`, `cloud_key`, `uploaded_file`. Base64 payloads are decoded and scanned for URLs/IPs and printable scripts; percent-encoded form bodies are decoded too.

Structured `extra` fields include:
- HTTP/TLS: `tls_version`, `tls_cipher`, `tls_sni`, `tls_alpn`, `tls_client_cert` per request; TLS ClientHello handshake events with `ja3`, `ja3_str`, `ja4`, SNI/ALPN/versions.
- SSH: `session_id`, `username`, `auth_method`, `client_version`, persona/hostname/cwd, `hassh` + advertised kex/enc/mac/comp on handshake, `env`, `pty`/request events, command `duration_ms`; SCP/SFTP uploads with filename, size, sha256, preview.
- Ollama/LiteLLM: `model`, `name`, `prompt`, `message`, `stream`, `tools`, `modelfile`, `input` (structured from JSON).
- Docker: image, cmd, binds, privileged, network/pid modes, cap_add.
- Jenkins: `script_len`/`script_sha256`, form-decoded script, login username/password.
- Kubernetes/kubelet: `namespace`, `resource`, `name`, `api_group`/`api_version`, kubelet `command` and pod/container path fields.
- Memcached: data size/sha256 for `set`/`add`/etc.

Every event also has a short `fingerprint` (service/IP/protocol/method/path/body hash) used for repeat aggregation in the viewer. Raw events are still stored in full.

## Web viewer (HTTPS on port 5)

Open `https://<server-ip>:5/`, accept the self-signed certificate, and log in with `VIEWER_USER` / `VIEWER_PASSWORD`.

Features:
- filters: service (all service log types), date range, IP, country, User-Agent, method, HTTP status, artifact type, extra field text, full-text search
- aggregate repeated events (`xN` badge + first/last seen) while keeping raw logs intact
- pagination (`Load More`), live refresh mode (5s)
- charts/stats: totals, per-service, per-country, per-day, artifact types, top IPs, and a clickable world map heatmap of requests by country that follows the active filters (rebuilt after the log table on Apply/live refresh; clicking a country filters it, clicking it again or using Clear removes the country filter)
- disk usage card: free space, total/used and percent for the logs filesystem (`df -h` style)
- click an IP for a cross-service dossier (country/ASN/org, first/last, per-service counts, usernames, unique artifacts, recent events)
- expandable event details: body, response, all headers, extra, artifacts, timing/bytes/conn id/fingerprint; Astra/Ollama/LiteLLM `POST` rows highlight the extracted user message (from `messages`, `prompt`, `input` or function `content`) instead of requiring JSON digging
- export matching events to JSON or CSV
- viewer login audit: failed/successful Basic Auth attempts logged to `viewer.jsonl`
- canary panel: shows recent reuse of planted credentials (Kubernetes kubeconfig/service account tokens, Docker registry/auth tokens, etcd credentials, Jenkins/GitHub/Telegram/OpenAI tokens, Jupyter/LiteLLM tokens) on any HTTP service; hits are also recorded as `canary` events. Shows five rows with internal scrolling and a **View all / Collapse** toggle; click a hit to filter the log table to the target service/IP/time window and expand the matching request details
- game captcha panel: shows recent players/sessions with recorded time, IP/country, play duration, result/score and clickable gameplay video or events file links; five rows with scrolling and **View all / Collapse**; videos are served through the authenticated `/api/game/file` endpoint

## Running with Docker Compose

Create `.env` next to `docker-compose.yml` (not committed):

```sh
VIEWER_USER=admin
VIEWER_PASSWORD=change-me-please
HONEYPOT_PUBLIC_HOST=185.210.153.154
```

Optional GeoIP/ASN data (server downloads, not committed):

```sh
mkdir -p app/geoip
curl -fsSL -o app/geoip/dbip-country-lite-2026-12.csv.gz https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz
curl -fsSL -o app/geoip/dbip-asn-lite-2026-12.csv.gz https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz
```

Then:

```sh
docker compose up -d --build
```

Compose publishes the ports in the table above and mounts `app/keys/`, `app/logs/` and `app/geoip/`.

`HONEYPOT_PUBLIC_HOST` controls the host written into planted client configs: kubeconfig (`~/.kube/config`, `/root/.kube/config`, `/etc/kubernetes/admin.conf`, Jenkins/Jupyter/MCP endpoints), Docker (`~/.docker/config.json` with `DOCKER_HOST=tcp://<host>:2375`), Jenkins/Git (`~/.netrc`, `~/.git-credentials` pointing at `<host>:8080`), LiteLLM (`~/.config/litellm/config.yaml` pointing at `<host>:4000`), and etcd (`/etc/etcd/etcd.conf` pointing at `<host>:2379`). Set it to the server's public IP/domain so stolen configs point back to the honeypot management APIs; when an attacker replays the planted bearer/basic/registry token against any HTTP service, the request is logged as a `canary` event and appears in the viewer's **Canary token reuse** panel.

The container runs as UID `1000`; when creating the mounted directories manually on the host, make sure they are writable by that UID (`chown -R 1000:1000 app/keys app/logs app/geoip`).

## Local build and run

Pure Go, no CGO or SQLite dependency:

```sh
cd app
CGO_ENABLED=0 go build -o server ./cmd/honeypot
VIEWER_PASSWORD=change-me ./server fakeshell -p 2222 -k keys/id_rsa -C
```

## Flags

| Flag | Description |
| --- | --- |
| `-p, --port` | SSH port (default 22) |
| `-i, --interface` | Bind address (default 0.0.0.0) |
| `-k, --key` | SSH host private key path, generated if missing |
| `-f, --fingerprint` | SSH server version string |
| `--logs-dir` | Per-service JSONL log root (default `logs`) |
| `--geoip-dir` | DB-IP Lite CSV directory (default `geoip`) |
| `--cert-dir` | Self-signed TLS certificate directory (default `keys`) |
| `--ollama-port` | Ollama API port (default 11434) |
| `--docker-port` | Docker API port (default 2375) |
| `--jenkins-port` | Jenkins port (default 8080) |
| `--kube-api-port` | Kubernetes API port (default 6443) |
| `--kubelet-port` | Kubelet HTTPS port (default 10250) |
| `--kubelet-ro-port` | Kubelet read-only HTTP port (default 10255) |
| `--etcd-port` | etcd port (default 2379) |
| `--comfyui-port` | ComfyUI port (default 8188) |
| `--jupyter-port` | Jupyter port (default 8888) |
| `--litellm-port` | LiteLLM port (default 4000) |
| `--astra-port` | Astra 6.3 model portal port (default 7860) |
| `--game-port` | Web game captcha port (default 8000) |
| `--rdp-port` | RDP honeypot port (default 3389) |
| `--memcached-port` | Memcached port (default 11211) |
| `--telnet-port` | Telnet port (default 23) |
| `--viewer-port` | HTTPS viewer port (default 8443) |
| `--viewer-user` | Viewer basic auth user (or `VIEWER_USER`, default `admin`) |
| `--viewer-pass` | Viewer basic auth password (or `VIEWER_PASSWORD`, required) |
| `-H, --hostname` | Override hostname for fake shell (`fakeshell`; default: per-persona hostname) |
| `-C, --logcmd` | Log fake-shell commands to `ssh.jsonl` (`fakeshell`) |
| `-m, --message` | Warning message after authentication (`warn`) |

## Fake shell (SSH)

- Deterministic persona per SSH connection: Debian 12 x64, Ubuntu 22 x64, Alpine 3.19 arm64, CentOS 7 x64 + A100, Ubuntu 20 x64 + H100, Debian 12 AI node + H100, Ubuntu 22 as a Kubernetes pod (with serviceaccount token and cgroup). Each persona has its own hostname and IP; GPU personas advertise A100/H100 accelerators.
- Stateful per-session shell: virtual filesystem persists across commands (`>`, `>>`, `echo`, `printf`, `base64 -d > file`, `wget`/`curl -O`, `cp`, `mv`, `rm`, `mkdir`, `touch`, `cat`, `ls`, `head`, `tail`, `grep`, `awk`, `sh file`, `./file`, `source`), `cd`/`pwd`, environment variables (`export`, `VAR=val`, `$VAR`, `$?`), conditional `&&`/`||` tied to exit status, `test`/`[`.
- Bot-relevant commands: `uname` flags, `cat /etc/*`, `/proc/*`, `/sys/*`, `/run/secrets/kubernetes.io/*`, `free`, `df`, `lscpu`, `lspci`, `nvidia-smi` pipelines, `systemd-detect-virt`, `crontab`, `ps`, `ss`, `ip`, `ifconfig`, `mount` (overlay for Kubernetes pod), `wget`/`curl`, `sudo`/`nohup`/`setsid`/`timeout`, `busybox`, `strings`, `ldd`, `openssl`, `kubectl`, `apt`/`yum`, `id`, `hostname`, etc.
- Shell parsing supports `;`, `&&`, `||`, pipes `|` with `grep`/`egrep`/`awk`/`head`/`tail`/`cut`/`tr`/`sort`/`uniq`/`wc`/`sed`/`base64 -d`, redirections, `echo -e` hex/octal escapes, `$((...))` arithmetic, `$$`, `$#`, positional parameters via `set --`, shell functions, and recursive `sudo`/`sh -c`/script/base64-decoded execution.
- Simulated bot loaders: `tftp`, `nc`, `wget`, `curl` and `gunzip` dropped payloads are tracked in the session virtual FS; executing a bot binary (for example `/tmp/b.<pid>`) creates `/tmp/.botid` and `/tmp/.botpid`, so loaders that poll for the bot ID finish instead of looping.
- SSH metadata: password, public key and keyboard-interactive attempts; client banner and KEXINIT HASSH/algorithms; env and pty requests; per-command timing; session start/end with duration/bytes/command count.
- Upload capture: SCP (`scp -t`) and SFTP uploads are recorded with path, size, sha256 and text/base64 preview, saved as deduplicated samples under `logs/files/uploads/<sha256>` (up to 64 MiB), and placed in the session virtual FS; uploaded files stay visible to later connections from the same IP so cleanup and `chmod +x ... && ./...` follow-up commands find them. A simulated compromised host starts with rival miner artifacts (`/var/tmp/Documents/.diicot`, `/var/tmp/.update-logs/History|Update`, `/tmp/.diicot`, etc.) and rival processes (`java`, `cnrig`, `xmrig`, `Opera`) so the bot's cleanup/kill sequence finds and removes them instead of failing; missing paths/processes still get realistic `chattr`/`killall` errors. `history -c` and removal of `.bash_history`/`.zsh_history` clear the simulated history.
