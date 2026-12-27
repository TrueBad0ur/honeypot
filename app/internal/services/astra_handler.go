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
		if strings.HasPrefix(p, "/ollama/") {
			p = strings.TrimPrefix(p, "/ollama")
		}
		switch p {
		case "/api/v1/chat/completions", "/api/v1/completions", "/api/v1/messages", "/api/v1/responses", "/api/v1/embeddings", "/api/v1/models":
			p = strings.TrimPrefix(p, "/api")
		}
		headers := map[string]string{
			"X-Model-Name":   astraModelName,
			"X-Model-Status": "overloaded",
		}
		extra := map[string]string{"model": astraModelID, "status": "overloaded"}
		for k, v := range astraAuthExtra(body) {
			extra[k] = v
		}
		if key := liteLLMAPIKey(r); key != "" {
			extra["api_key"] = truncatePreview(key, 512)
		}
		if resp, ct, ok := astraExtraResponse(r, body); ok {
			extra["static_route"] = "true"
			respondExtra(w, r, l, body, 200, ct, resp, headers, extra)
			return
		}
		if resp, ct, ok := decoySecretResponse(r); ok {
			extra["decoy_file"] = "true"
			respondExtra(w, r, l, body, 200, ct, resp, headers, extra)
			return
		}
		isGet := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch {
		case isGet && (p == "/" || p == "/login" || p == "/register" || p == "/signup" || p == "/admin" || p == "/dashboard" || p == "/chat" || p == "/playground"):
			respondExtra(w, r, l, body, 200, "text/html; charset=utf-8", astraPageHTML, headers, extra)
		case isGet && p == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", headers)
		case isGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", headers)
		case r.Method == http.MethodPost && (p == "/login" || p == "/register" || p == "/signup" || p == "/api/login" || p == "/api/register" || p == "/api/signup" || p == "/auth" || p == "/api/auth" || p == "/signin" || p == "/api/signin" || p == "/api/auth/signin" || p == "/api/auth/signup" || p == "/api/auth/sign-in/email" || p == "/api/auth/sign-up/email" || p == "/api/v1/auths/signup" || p == "/api/v1/auths/signin"):
			if strings.HasPrefix(p, "/api/") {
				if p == "/api/login" || p == "/api/auth" {
					resp := fmt.Sprintf(`{"ok":true,"access":"granted","model":%q,"model_id":%q}`, astraModelName, astraModelID)
					respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
					return
				}
				headers["Set-Cookie"] = "astra_access=" + astraAuthToken() + "; Path=/; Max-Age=86400; SameSite=Lax"
				respondExtra(w, r, l, body, 200, jsonContentType(r), astraAuthUserJSON(body), headers, extra)
				return
			}
			headers["Location"] = "/"
			headers["Set-Cookie"] = "astra_access=" + astraAuthToken() + "; Path=/; Max-Age=86400; SameSite=Lax"
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", "", headers, extra)
		case isGet && (p == "/api/v1/auths/" || p == "/api/v1/auths" || p == "/api/v1/auths/get-session" || p == "/api/auth/get-session"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraSessionJSON(body), headers, extra)
		case isGet && (p == "/api/config" || p == "/api/v1/config"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraConfigJSON(), headers, extra)
		case isGet && p == "/api/version/updates":
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraVersionUpdatesJSON(), headers, extra)
		case (isGet || r.Method == http.MethodPost) && (p == "/connect" || p == "/api/connect" || p == "/v1/connect" || p == "/api/v1/connect"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraConnectJSON(), headers, extra)
		case r.Method == http.MethodPost && (p == "/api/v1/auths/signout" || p == "/api/auth/sign-out" || p == "/signout" || p == "/api/signout"):
			headers["Set-Cookie"] = "astra_access=; Path=/; Max-Age=0; SameSite=Lax"
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"ok":true,"status":"signed_out"}`, headers, extra)
		case r.Method == http.MethodPost && (p == "/api/v1/auths/add" || p == "/api/v1/auths/update/profile" || p == "/api/v1/auths/update/password" || p == "/api/v1/auths/update/timezone"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraAuthUserJSON(body), headers, extra)
		case r.Method == http.MethodPost && p == "/api/v1/functions/create":
			fnName := "sys_function"
			if idx := strings.Index(body, `"name"`); idx >= 0 {
				if rest := body[idx:]; strings.Count(rest, `"`) >= 4 {
					if start := strings.Index(rest, `:"`); start >= 0 {
						if end := strings.Index(rest[start+2:], `"`); end > 0 {
							fnName = rest[start+2 : start+2+end]
						}
					}
				}
			}
			resp := fmt.Sprintf(`{"id":"fn_7f3a9c2e1b6d4a8f","name":%q,"status":"active","runtime":"python3.11","endpoint":"/api/v1/functions/fn_7f3a9c2e1b6d4a8f/invoke"}`, fnName)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case r.Method == http.MethodPost && p == "/" && strings.Contains(body, "SOAP-ENV"):
			soap := `<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode><faultstring>VirtualBox web service is running in limited mode</faultstring></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>`
			respondExtra(w, r, l, body, 200, "text/xml; charset=utf-8", soap, headers, extra)
		case isGet && (p == "/v1/models" || p == "/models" || p == "/api/models"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraModelsJSON(), headers, extra)
		case isGet && p == "/api/tags":
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraTagsJSON(), headers, extra)
		case isGet && (p == "/api/version" || p == "/api/v1/version" || p == "/version" || p == "/system_stats"):
			resp := fmt.Sprintf(`{"version":"6.3.0","model":%q,"model_id":%q,"latest":true}`, astraModelName, astraModelID)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case isGet && (p == "/api/status" || p == "/status" || p == "/health" || p == "/healthz" || p == "/api/health" || p == "/api/auth/status"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), astraStatusJSON(), headers, extra)
		case r.Method == http.MethodConnect:
			headers["Allow"] = "GET, HEAD, POST, OPTIONS"
			respondExtra(w, r, l, body, 405, jsonContentType(r), `{"error":{"message":"CONNECT tunnel is not supported","type":"invalid_request_error","code":"method_not_allowed"}}`, headers, extra)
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
