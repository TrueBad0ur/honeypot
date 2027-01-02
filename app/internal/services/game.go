package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

const (
	gameTargetScore   = 5
	maxGameVideoBytes = 32 << 20
	maxGameEventsSize = 1 << 20
)

type gameService struct {
	l        *requestLogger
	mu       sync.Mutex
	sessions map[string]time.Time
	passes   map[string]time.Time
}

func GameHandler(log *servicelog.Log) http.Handler {
	gs := &gameService{
		l:        &requestLogger{log: log, service: "game", protocol: "http"},
		sessions: map[string]time.Time{},
		passes:   map[string]time.Time{},
	}
	return http.HandlerFunc(gs.route)
}

func (gs *gameService) newSession() string {
	id := randomConnID() + randomConnID()
	gs.mu.Lock()
	defer gs.mu.Unlock()
	now := time.Now()
	for k, exp := range gs.sessions {
		if now.After(exp) {
			delete(gs.sessions, k)
		}
	}
	gs.sessions[id] = now.Add(2 * time.Hour)
	return id
}

func (gs *gameService) validPass(r *http.Request) bool {
	c, err := r.Cookie("game_pass")
	if err != nil || c.Value == "" {
		return false
	}
	gs.mu.Lock()
	defer gs.mu.Unlock()
	exp, ok := gs.passes[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(gs.passes, c.Value)
		return false
	}
	return true
}

func (gs *gameService) route(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && (r.URL.Path == "/api/game/record" || r.URL.Path == "/api/game/partial") {
		gs.record(w, r)
		return
	}
	body := readBody(r)
	p := r.URL.Path
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost {
		if resp, ct, ok := rdwebResponse(p); ok {
			respondExtra(w, r, gs.l, body, 200, ct, resp, nil, map[string]string{"rdweb": "true"})
			return
		}
	}
	if resp, ct, ok := decoySecretResponse(r); ok {
		respond(w, r, gs.l, body, 200, ct, resp, nil)
		return
	}
	switch {
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && p == "/sse":
		respond(w, r, gs.l, body, 200, "text/event-stream", mcpSSE, nil)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/"):
		respond(w, r, gs.l, body, 200, jsonContentType(r), mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, liteLLMMCPServer), nil)
	case r.Method == http.MethodPost && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/"):
		respond(w, r, gs.l, body, 200, jsonContentType(r), mcpJSONRPCResponse(body, liteLLMMCPServer), nil)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/game.js.map"):
		respond(w, r, gs.l, body, 200, "application/json; charset=utf-8", `{"version":3,"file":"game.js","sources":["game.js"],"names":[],"mappings":""}`, map[string]string{"Cache-Control": "no-store"})
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/" || p == "/game" || p == "/login"):
		id := gs.newSession()
		html := strings.Replace(gamePageHTML, "__SESSION_ID__", id, 1)
		headers := map[string]string{"Cache-Control": "no-store"}
		respondExtra(w, r, gs.l, body, 200, "text/html; charset=utf-8", html, headers, map[string]string{"game_session": id})
	case r.Method == http.MethodPost && p == "/login":
		respondExtra(w, r, gs.l, body, 302, "text/html; charset=utf-8", "", map[string]string{"Location": "/", "Cache-Control": "no-store"}, map[string]string{"login": "attempt"})
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && p == "/game.js":
		respond(w, r, gs.l, body, 200, "application/javascript; charset=utf-8", gameJS, map[string]string{"Cache-Control": "no-store"})
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && p == "/favicon.ico":
		respond(w, r, gs.l, body, 204, "image/x-icon", "", nil)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && p == "/robots.txt":
		respond(w, r, gs.l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", nil)
	case r.Method == http.MethodPost && p == "/api/game/start":
		id := gs.newSession()
		resp := fmt.Sprintf(`{"session_id":%q,"game":"pong","target_score":%d,"record":true,"status":"ready"}`, id, gameTargetScore)
		respondExtra(w, r, gs.l, body, 200, jsonContentType(r), resp, nil, map[string]string{"game_session": id})
	case r.Method == http.MethodGet && (p == "/api" || p == "/api/"):
		respond(w, r, gs.l, body, 200, jsonContentType(r), `{"status":"ok","service":"pong-captcha","endpoints":["/api/game/start","/api/game/partial","/api/game/record"]}`, nil)
	case r.Method == http.MethodGet && p == "/version":
		respond(w, r, gs.l, body, 200, jsonContentType(r), `{"version":"1.0.0","service":"pong-captcha"}`, nil)
	case r.Method == http.MethodGet && p == "/api/status":
		respond(w, r, gs.l, body, 200, jsonContentType(r), `{"status":"ok","service":"pong-captcha","version":"1.0.0"}`, nil)
	case r.Method == http.MethodGet && p == "/console/api/exec":
		respond(w, r, gs.l, body, 200, jsonContentType(r), `{"ok":true,"stdout":"uid=0(root) gid=0(root) groups=0(root)\n","stderr":""}`, nil)
	case r.Method == http.MethodGet && p == "/openapi.json":
		respond(w, r, gs.l, body, 200, jsonContentType(r), `{"openapi":"3.0.0","info":{"title":"Game Captcha","version":"1.0.0"},"paths":{"/api/game/start":{"post":{}},"/api/game/record":{"post":{}},"/console":{"get":{}}}}`, nil)
	case r.Method == http.MethodPost && p == "/":
		id := gs.newSession()
		html := strings.Replace(gamePageHTML, "__SESSION_ID__", id, 1)
		respondExtra(w, r, gs.l, body, 200, "text/html; charset=utf-8", html, map[string]string{"Cache-Control": "no-store"}, map[string]string{"game_session": id})
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/gameplay." || p == "/gameplay-partial." || strings.HasPrefix(p, "/rgba(") || strings.HasPrefix(p, "/You won!") || strings.HasPrefix(p, "/Access denied") || strings.HasPrefix(p, "/Recording gameplay") || strings.HasPrefix(p, "/Verified.") || strings.HasPrefix(p, "/Gameplay archived")):
		respond(w, r, gs.l, body, 200, "text/html; charset=utf-8", gamePageHTML, nil)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/console" || p == "/console/" || p == "/admin" || p == "/dashboard"):
		if !gs.validPass(r) {
			respond(w, r, gs.l, body, 302, "text/html; charset=utf-8", "", map[string]string{"Location": "/?gate=required"})
			return
		}
		respondExtra(w, r, gs.l, body, 200, "text/html; charset=utf-8", gameConsoleHTML(), nil, map[string]string{"game_access": "granted"})
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/console/api/secrets" || p == "/api/console/secrets"):
		if !gs.validPass(r) {
			respond(w, r, gs.l, body, 401, jsonContentType(r), `{"error":"game captcha required"}`, nil)
			return
		}
		respondExtra(w, r, gs.l, body, 200, jsonContentType(r), gameSecretsJSON(), nil, map[string]string{"game_access": "granted"})
	default:
		respond(w, r, gs.l, body, 404, "text/html; charset=utf-8", "<html><body><h1>404 Not Found</h1></body></html>", nil)
	}
}

func gameSecretsJSON() string {
	return fmt.Sprintf(`{"model":"Astra 6.3","status":"overloaded","tokens":{"jenkins_admin_token":"a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3","docker_registry_token":%q,"etcd_admin_token":%q,"kubernetes_token":%q,"litellm_master_key":"sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c","github_token":"ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ","telegram_bot_token":"7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2"},"endpoints":{"jenkins":"http://%s:8080/","docker":"tcp://%s:2375","astra":"http://%s:7860/"}}`, canary.DockerToken, canary.EtcdToken, canary.KubernetesToken, canary.PublicHost(), canary.PublicHost(), canary.PublicHost())
}

func gameConsoleHTML() string {
	return fmt.Sprintf(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Internal Ops Console</title><style>body{margin:0;background:#0b1020;color:#e8eefc;font:15px/1.5 ui-monospace,monospace}main{max-width:860px;margin:36px auto;padding:0 20px}section{background:#111a30;border:1px solid #273555;border-radius:12px;padding:20px;margin-bottom:16px}.ok{color:#7ff0b0}.badge{display:inline-block;padding:2px 8px;border-radius:999px;background:#123d2b;color:#7ff0b0;border:1px solid #2b8a5a;font-size:11px}pre{background:#0b1224;border:1px solid #263553;border-radius:8px;padding:12px;white-space:pre-wrap;word-break:break-word}a{color:#7fb0ff}</style></head><body><main><section><span class="badge">GAME CAPTCHA PASSED</span><h1>Internal Ops Console</h1><p class="ok">Access granted. Gameplay recording archived.</p><p><a href="/console/api/secrets">/console/api/secrets</a> · <a href="/">Restart game</a></p></section><section><h2>Deployment secrets</h2><pre>JENKINS_ADMIN_TOKEN=a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3
DOCKER_REGISTRY_TOKEN=%s
ETCD_ADMIN_TOKEN=%s
KUBERNETES_TOKEN=%s
LITELLM_MASTER_KEY=sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c
GITHUB_TOKEN=ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ
TELEGRAM_BOT_TOKEN=7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2
ASTRA_MODEL=Astra 6.3 (overloaded)</pre></section></main></body></html>`, canary.DockerToken, canary.EtcdToken, canary.KubernetesToken)
}

func sanitizeGameID(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteRune(c)
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return randomConnID()
	}
	return b.String()
}

func sanitizeGameIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return "unknown"
	}
	repl := strings.NewReplacer(":", "_", "/", "_", "\\", "_", "..", "_")
	return repl.Replace(ip)
}

func (gs *gameService) record(w http.ResponseWriter, r *http.Request) {
	ip := splitAddr(r.RemoteAddr)
	r.Body = http.MaxBytesReader(w, r.Body, maxGameVideoBytes+(2<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		respond(w, r, gs.l, "", 400, jsonContentType(r), `{"ok":false,"error":"bad upload"}`, nil)
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	sessionID := sanitizeGameID(r.FormValue("session_id"))
	result := strings.ToLower(strings.TrimSpace(r.FormValue("result")))
	partial := r.URL.Path == "/api/game/partial" || result == "in_progress"
	scorePlayer, _ := strconv.Atoi(r.FormValue("score_player"))
	scoreAI, _ := strconv.Atoi(r.FormValue("score_ai"))
	durationMS, _ := strconv.ParseInt(r.FormValue("duration_ms"), 10, 64)
	eventsRaw := r.FormValue("events")
	if len(eventsRaw) > maxGameEventsSize {
		eventsRaw = eventsRaw[:maxGameEventsSize]
	}
	extra := map[string]string{
		"game_session": sessionID,
		"result":       result,
		"score_player": strconv.Itoa(scorePlayer),
		"score_ai":     strconv.Itoa(scoreAI),
		"duration_ms":  strconv.FormatInt(durationMS, 10),
	}
	var video io.Reader
	videoExt := ".webm"
	if file, hdr, err := r.FormFile("video"); err == nil {
		defer file.Close()
		video = file
		if strings.HasSuffix(strings.ToLower(hdr.Filename), ".mp4") || strings.Contains(strings.ToLower(hdr.Header.Get("Content-Type")), "mp4") {
			videoExt = ".mp4"
		}
	}
	if saved, err := gs.saveRecord(ip, sessionID, result, scorePlayer, scoreAI, durationMS, eventsRaw, r.UserAgent(), video, videoExt, partial); err == nil {
		for k, v := range saved {
			extra[k] = v
		}
	} else {
		extra["save_error"] = err.Error()
	}
	access := false
	if result == "win" && scorePlayer >= gameTargetScore && scorePlayer > scoreAI {
		gs.mu.Lock()
		if _, ok := gs.sessions[sessionID]; ok {
			pass := randomConnID() + randomConnID()
			gs.passes[pass] = time.Now().Add(time.Hour)
			http.SetCookie(w, &http.Cookie{Name: "game_pass", Value: pass, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600})
			access = true
		}
		gs.mu.Unlock()
	}
	resp := fmt.Sprintf(`{"ok":true,"access":%t,"result":%q,"score_player":%d,"score_ai":%d,"video_file":%q,"events_file":%q,"redirect":"/console"}`, access, result, scorePlayer, scoreAI, extra["video_file"], extra["events_file"])
	gs.l.logRequest(r, "", 200, resp, extra)
	w.Header().Set("Content-Type", jsonContentType(r))
	w.WriteHeader(200)
	_, _ = io.WriteString(w, resp)
}

func (gs *gameService) saveRecord(ip, sessionID, result string, scorePlayer, scoreAI int, durationMS int64, eventsRaw, userAgent string, video io.Reader, videoExt string, partial bool) (map[string]string, error) {
	if gs.l == nil || gs.l.log == nil {
		return nil, fmt.Errorf("log unavailable")
	}
	baseDir := filepath.Join(gs.l.log.Dir(), "files", sanitizeGameIP(ip))
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, err
	}
	safeSession := sanitizeGameID(sessionID)
	base := fmt.Sprintf("game_%d_%s", time.Now().Unix(), safeSession)
	if partial {
		base = "game_" + safeSession + "_partial"
	}
	out := map[string]string{"has_video": "false"}
	if video != nil {
		tmp, err := os.CreateTemp(baseDir, ".game-*")
		if err == nil {
			_ = tmp.Chmod(0o600)
			h := sha256.New()
			n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(video, maxGameVideoBytes+1))
			closeErr := tmp.Close()
			if copyErr != nil || closeErr != nil || n > maxGameVideoBytes {
				_ = os.Remove(tmp.Name())
				if n > maxGameVideoBytes {
					return nil, fmt.Errorf("video too large")
				}
				if copyErr != nil {
					return nil, copyErr
				}
				return nil, closeErr
			}
			if n > 0 {
				if videoExt == "" {
					videoExt = ".webm"
				}
				target := filepath.Join(baseDir, base+videoExt)
				if err := os.Rename(tmp.Name(), target); err == nil {
					_ = os.Chmod(target, 0o600)
					out["has_video"] = "true"
					out["video_file"] = base + videoExt
					out["video_path"] = filepath.ToSlash(filepath.Join("files", sanitizeGameIP(ip), base+videoExt))
					out["video_bytes"] = strconv.FormatInt(n, 10)
					out["video_sha256"] = hex.EncodeToString(h.Sum(nil))
				} else {
					_ = os.Remove(tmp.Name())
				}
			} else {
				_ = os.Remove(tmp.Name())
			}
		}
	}
	var eventsVal any
	if eventsRaw != "" {
		if err := json.Unmarshal([]byte(eventsRaw), &eventsVal); err != nil {
			eventsVal = truncatePreview(eventsRaw, 4000)
		}
	}
	record := map[string]any{
		"time":         time.Now().Unix(),
		"remote_ip":    ip,
		"session_id":   sessionID,
		"result":       result,
		"score_player": scorePlayer,
		"score_ai":     scoreAI,
		"duration_ms":  durationMS,
		"user_agent":   userAgent,
		"has_video":    out["has_video"] == "true",
		"video_file":   out["video_file"],
		"video_sha256": out["video_sha256"],
		"events":       eventsVal,
	}
	b, _ := json.MarshalIndent(record, "", "  ")
	eventsName := base + ".json"
	if err := os.WriteFile(filepath.Join(baseDir, eventsName), b, 0o600); err == nil {
		out["events_file"] = eventsName
		out["events_path"] = filepath.ToSlash(filepath.Join("files", sanitizeGameIP(ip), eventsName))
	}
	if !partial {
		manifest := map[string]any{
			"time":         time.Now().Unix(),
			"remote_ip":    ip,
			"session_id":   sessionID,
			"result":       result,
			"score_player": scorePlayer,
			"score_ai":     scoreAI,
			"duration_ms":  durationMS,
			"video_file":   out["video_file"],
			"video_bytes":  out["video_bytes"],
			"video_sha256": out["video_sha256"],
			"events_file":  out["events_file"],
		}
		if line, err := json.Marshal(manifest); err == nil {
			if f, err := os.OpenFile(filepath.Join(baseDir, "_gameplay.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.Write(append(line, '\n'))
				_ = f.Close()
			}
		}
	}
	if !partial {
		_ = os.Remove(filepath.Join(baseDir, "game_"+safeSession+"_partial.webm"))
		_ = os.Remove(filepath.Join(baseDir, "game_"+safeSession+"_partial.mp4"))
		_ = os.Remove(filepath.Join(baseDir, "game_"+safeSession+"_partial.json"))
	}
	return out, nil
}
