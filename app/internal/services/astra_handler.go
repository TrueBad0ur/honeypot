package services

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"ssh-honeypot/internal/servicelog"
)

func AstraHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "astra", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		headers := map[string]string{
			"X-Model-Name":   astraModelName,
			"X-Model-Status": "overloaded",
		}
		extra := map[string]string{"model": astraModelID, "status": "overloaded"}
		if key := liteLLMAPIKey(r); key != "" {
			extra["api_key"] = truncatePreview(key, 512)
		}
		isGet := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch {
		case isGet && (p == "/" || p == "/login" || p == "/chat" || p == "/playground"):
			respondExtra(w, r, l, body, 200, "text/html; charset=utf-8", astraPageHTML, headers, extra)
		case isGet && p == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", headers)
		case isGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", headers)
		case r.Method == http.MethodPost && (p == "/login" || p == "/api/login" || p == "/auth" || p == "/api/auth" || p == "/signin"):
			if strings.HasPrefix(p, "/api/") {
				resp := fmt.Sprintf(`{"ok":true,"access":"granted","model":%q,"model_id":%q,"status":"overloaded","message":%q}`, astraModelName, astraModelID, astraBanner)
				respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
				return
			}
			headers["Location"] = "/"
			headers["Set-Cookie"] = "astra_access=any; Path=/; Max-Age=3600; SameSite=Lax"
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", "", headers, extra)
		case isGet && (p == "/v1/models" || p == "/models" || p == "/api/models"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraModelsJSON(), headers, extra)
		case isGet && p == "/api/tags":
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraTagsJSON(), headers, extra)
		case isGet && (p == "/api/version" || p == "/version"):
			resp := fmt.Sprintf(`{"version":"6.3.0","model":%q,"model_id":%q,"latest":true,"status":"overloaded"}`, astraModelName, astraModelID)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case isGet && (p == "/api/status" || p == "/status" || p == "/health" || p == "/healthz" || p == "/api/auth/status"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraStatusJSON(), headers, extra)
		case r.Method == http.MethodPost && (p == "/v1/chat/completions" || p == "/chat" || p == "/v1/completions" || p == "/v1/messages" || p == "/v1/responses" || p == "/v1/embeddings" || p == "/api/chat" || p == "/api/generate" || p == "/api/chat/completions" || p == "/api/inference"):
			now := time.Now().Unix()
			headers["Retry-After"] = "600"
			if wantsStream(r, body) && p != "/v1/embeddings" {
				resp, ct := astraStreamResponse(p, now)
				respondExtra(w, r, l, body, 200, ct, resp, headers, extra)
				return
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraInferenceJSON(p, now), headers, extra)
		case r.Method == http.MethodOptions:
			headers["Allow"] = "GET, HEAD, POST, OPTIONS"
			respondExtra(w, r, l, body, 204, "text/plain; charset=utf-8", "", headers, extra)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), `{"error":{"message":"Not Found","type":"invalid_request_error","code":"not_found"}}`, headers)
		}
	})
}
