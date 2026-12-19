package services

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"ssh-honeypot/internal/servicelog"
)

const jenkinsPage = `<!DOCTYPE html><html><head><title>Dashboard [Jenkins]</title></head><body><div id="page-header"><h1>Dashboard</h1></div><div id="main-panel"><p>Welcome to Jenkins!</p><ul><li><a href="/script">Script Console</a></li><li><a href="/manage">Manage Jenkins</a></li></ul></div></body></html>`

const jenkinsConsolePage = `<!DOCTYPE html><html><head><title>Script Console [Jenkins]</title></head><body><div id="main-panel"><h1>Script Console</h1><textarea name="script" rows="20" cols="80"></textarea><form method="post" action="/script"><textarea name="script"></textarea></form></div></body></html>`

const jenkinsLoginPage = `<!DOCTYPE html><html><head><title>Sign in [Jenkins]</title></head><body><form method="post" action="j_spring_security_check"><input name="j_username" id="j_username"><input name="j_password" id="j_password" type="password"><button id="yui-gen1-button">Sign in</button></form></body></html>`

func JenkinsHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "jenkins", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		headers := map[string]string{
			"X-Jenkins":              "2.492.1",
			"X-Jenkins-Session":      "8f3b2c1d",
			"X-Content-Type-Options": "nosniff",
		}
		path := r.URL.Path

		script := body
		if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			if vals, err := url.ParseQuery(body); err == nil {
				if s := vals.Get("script"); s != "" {
					script = s
				}
			}
		}

		switch {
		case r.Method == http.MethodGet && (path == "/" || path == ""):
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsPage, headers)
		case r.Method == http.MethodGet && path == "/login":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsLoginPage, headers)
		case r.Method == http.MethodPost && path == "/j_spring_security_check":
			_ = script
			headers["Location"] = "/"
			respond(w, r, l, body, 302, "text/html; charset=utf-8", "", headers)
		case r.Method == http.MethodGet && (path == "/script" || path == "/scriptText"):
			if path == "/scriptText" {
				respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", headers)
				return
			}
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsConsolePage, headers)
		case r.Method == http.MethodPost && path == "/scriptText":
			resp := "Result: true\n"
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", resp, headers)
		case r.Method == http.MethodPost && path == "/script":
			resp := `<div class="console-output">Result: true</div>` + "\n<!-- script length: " + fmt.Sprint(len(script)) + " -->"
			respond(w, r, l, body, 200, "text/html; charset=utf-8", resp, headers)
		case r.Method == http.MethodGet && path == "/crumbIssuer/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"crumb":"a1b2c3d4e5f6","crumbRequestField":"Jenkins-Crumb"}`, headers)
		case r.Method == http.MethodGet && path == "/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.Hudson","mode":"NORMAL","nodeName":"","numExecutors":2,"quietingDown":false}`, headers)
		case r.Method == http.MethodGet && path == "/whoAmI/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"name":"anonymous","authenticated":false}`, headers)
		case r.Method == http.MethodGet && path == "/manage":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<html><head><title>Manage Jenkins [Jenkins]</title></head><body><h1>Manage Jenkins</h1></body></html>`, headers)
		default:
			respond(w, r, l, body, 404, "text/html; charset=utf-8", `<html><head><title>Not Found</title></head><body><h1>HTTP Status 404 - Not Found</h1></body></html>`, headers)
		}
	})
}
