package services

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/servicelog"
)

const (
	maxRequestBody = 64 << 10
	maxLogResponse = 8 << 10
	maxLogHeaders  = 8
)

type requestLogger struct {
	log      *servicelog.Log
	service  string
	protocol string
}

func splitAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func captureHeaders(h http.Header) map[string]string {
	out := make(map[string]string, maxLogHeaders)
	for _, k := range []string{"User-Agent", "Authorization", "Content-Type", "Host", "X-Forwarded-For", "X-Api-Key", "Cookie", "Accept"} {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func readBody(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if len(b) > maxRequestBody {
		return string(b[:maxRequestBody]) + "...[truncated]"
	}
	return string(b)
}

func (l *requestLogger) logRequest(r *http.Request, body string, status int, response string, extra map[string]string) {
	ip := splitAddr(r.RemoteAddr)
	if len(response) > maxLogResponse {
		response = response[:maxLogResponse] + "...[truncated]"
	}
	ev := servicelog.Event{
		Time:      time.Now().Unix(),
		Service:   l.service,
		RemoteIP:  ip,
		Protocol:  l.protocol,
		Method:    r.Method,
		Path:      r.URL.RequestURI(),
		Status:    status,
		Headers:   captureHeaders(r.Header),
		Body:      body,
		Response:  response,
		Artifacts: loot.Extract(body + " " + r.URL.RequestURI()),
		Extra:     extra,
	}
	if err := l.log.Write(ev); err != nil {
		// Best-effort: never crash a honeypot listener because logging failed.
		_ = err
	}
}

func respond(w http.ResponseWriter, r *http.Request, l *requestLogger, reqBody string, status int, contentType string, body string, headers map[string]string) {
	respondExtra(w, r, l, reqBody, status, contentType, body, headers, nil)
}

func respondExtra(w http.ResponseWriter, r *http.Request, l *requestLogger, reqBody string, status int, contentType string, body string, headers map[string]string, extra map[string]string) {
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(status)
	if body != "" {
		_, _ = io.WriteString(w, body)
	}
	l.logRequest(r, reqBody, status, body, extra)
}

func jsonContentType(r *http.Request) string {
	return "application/json"
}

func wantsStream(r *http.Request, body string) bool {
	if r.URL.Path == "/api/pull" {
		return true
	}
	return strings.Contains(body, `"stream":true`) || strings.Contains(body, `"stream": true`)
}
