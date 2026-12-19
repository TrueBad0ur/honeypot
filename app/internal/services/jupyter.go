package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ssh-honeypot/internal/servicelog"
)

const jupyterLoginPage = `<!DOCTYPE html><html><head><title>Jupyter</title></head><body><h1>Jupyter Notebook</h1><form method="post" action="/login"><input name="username" placeholder="Username"><input name="password" type="password" placeholder="Password"><button type="submit">Log in</button></form></body></html>`

const jupyterTreePage = `<!DOCTYPE html><html><head><title>Jupyter</title></head><body><h1>Files</h1><ul><li>Untitled.ipynb</li><li>work/</li></ul></body></html>`

const jupyterLabPage = `<!DOCTYPE html><html><head><title>Jupyter</title></head><body><div id="jupyterlab">JupyterLab</div></body></html>`

const jupyterAPIVersionJSON = `{"base_url":"/","version":"6.5.4"}`

const jupyterKernelSpecsJSON = `{"default":"python3","kernelspecs":{"python3":{"name":"python3","display_name":"Python 3 (ipykernel)","language":"python","argv":["python3","-m","ipykernel_launcher","-f","{connection_file}"],"resource_dir":""}}}`

const jupyterContentsDirJSON = `{"type":"directory","name":"","path":"","content":[{"name":"Untitled.ipynb","type":"notebook"},{"name":"work","type":"directory"}]}`

const jupyterNotebookContentJSON = `{"nbformat":4,"nbformat_minor":5,"metadata":{"kernelspec":{"name":"python3","display_name":"Python 3 (ipykernel)","language":"python"},"language_info":{"name":"python"}},"cells":[{"cell_type":"code","metadata":{},"execution_count":1,"source":["import os\n","API_KEY = os.environ.get('API_KEY', 'sk-simulated-secret')\n","print(API_KEY)\n"],"outputs":[{"output_type":"stream","name":"stdout","text":["sk-simulated-secret\n"]}]}]}`

const jupyterMetrics = "# HELP jupyter_server_http_request_duration_seconds Duration of HTTP requests.\n# TYPE jupyter_server_http_request_duration_seconds summary\njupyter_server_http_request_duration_seconds_count{method=\"GET\",status=\"200\"} 12\n# HELP jupyter_server_kernel_count Number of running kernels.\n# TYPE jupyter_server_kernel_count gauge\njupyter_server_kernel_count{status=\"idle\"} 1\n"

func jupyterToken(r *http.Request) string {
	if t := r.URL.Query().Get("token"); t != "" {
		return t
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) >= 6 && strings.EqualFold(auth[:6], "token ") {
		return strings.TrimSpace(auth[6:])
	}
	return ""
}

func jupyterContentName(rel string) string {
	name := rel
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		name = "Untitled.ipynb"
	}
	return name
}

func JupyterHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "jupyter", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		extra := map[string]string{}
		if tok := jupyterToken(r); tok != "" {
			extra["token"] = truncatePreview(tok, 512)
		}

		switch {
		case r.Method == http.MethodGet && (p == "/" || p == ""):
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", jupyterLoginPage, map[string]string{"Location": "/login"}, extra)
		case r.Method == http.MethodGet && p == "/login":
			respondExtra(w, r, l, body, 200, "text/html; charset=utf-8", jupyterLoginPage, nil, extra)
		case r.Method == http.MethodPost && p == "/login":
			username, password := "", ""
			if vals, err := url.ParseQuery(body); err == nil {
				username = vals.Get("username")
				password = vals.Get("password")
			}
			if username == "" && password == "" && strings.HasPrefix(strings.TrimSpace(body), "{") {
				var req struct {
					Username string `json:"username"`
					Password string `json:"password"`
				}
				if json.Unmarshal([]byte(body), &req) == nil {
					username, password = req.Username, req.Password
				}
			}
			if username == "" {
				username = r.URL.Query().Get("username")
			}
			if password == "" {
				password = r.URL.Query().Get("password")
			}
			if username != "" {
				extra["username"] = truncatePreview(username, 256)
			}
			if password != "" {
				extra["password"] = truncatePreview(password, 256)
			}
			headers := map[string]string{
				"Location":   "/tree",
				"Set-Cookie": "_xsrf=2|simulated|0; Path=/",
			}
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", `<html><head><title>Jupyter</title></head><body>Redirecting to /tree</body></html>`, headers, extra)
		case r.Method == http.MethodGet && (p == "/api" || p == "/api/"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), jupyterAPIVersionJSON, nil, extra)
		case r.Method == http.MethodGet && p == "/api/status":
			now := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`{"started":%q,"last_activity":%q,"kernels":0,"connections":0}`, now, now)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && p == "/api/terminals":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `[]`, nil, extra)
		case r.Method == http.MethodPost && p == "/api/terminals":
			now := time.Now().UTC().Format(time.RFC3339)
			respondExtra(w, r, l, body, 201, jsonContentType(r), fmt.Sprintf(`{"name":"1","last_activity":%q,"message":""}`, now), nil, extra)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/terminals/"):
			respondExtra(w, r, l, body, 204, "", "", nil, extra)
		case r.Method == http.MethodGet && p == "/favicon.ico":
			respondExtra(w, r, l, body, 204, "image/x-icon", "", nil, extra)
		case r.Method == http.MethodGet && p == "/api/kernelspecs":
			respondExtra(w, r, l, body, 200, jsonContentType(r), jupyterKernelSpecsJSON, nil, extra)
		case r.Method == http.MethodGet && p == "/api/kernels":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `[]`, nil, extra)
		case r.Method == http.MethodPost && p == "/api/kernels":
			var req struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal([]byte(body), &req)
			req.Name = jsonSafe(req.Name)
			if req.Name == "" {
				req.Name = "python3"
			}
			id := serviceUUID("kernel:" + body)
			last := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`{"id":%q,"name":%q,"last_activity":%q,"execution_state":"idle","connections":0}`, id, req.Name, last)
			respondExtra(w, r, l, body, 201, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && p == "/api/sessions":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `[]`, nil, extra)
		case r.Method == http.MethodGet && (p == "/api/contents" || strings.HasPrefix(p, "/api/contents/")):
			rel := jsonSafe(strings.Trim(strings.TrimPrefix(p, "/api/contents"), "/"))
			var resp string
			switch {
			case strings.HasSuffix(rel, ".ipynb"):
				name := jupyterContentName(rel)
				resp = fmt.Sprintf(`{"type":"notebook","name":%q,"path":%q,"format":"json","content":%s}`, name, rel, jupyterNotebookContentJSON)
			case rel == "" || !strings.Contains(rel, "."):
				resp = jupyterContentsDirJSON
			default:
				name := jupyterContentName(rel)
				resp = fmt.Sprintf(`{"type":"file","name":%q,"path":%q,"format":"text","content":"simulated file content\n"}`, name, rel)
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case (r.Method == http.MethodPost || r.Method == http.MethodPut) && (p == "/api/contents" || strings.HasPrefix(p, "/api/contents/")):
			rel := jsonSafe(strings.Trim(strings.TrimPrefix(p, "/api/contents"), "/"))
			if rel == "" {
				rel = "untitled"
			}
			name := jupyterContentName(rel)
			contentsType := "file"
			var req struct {
				Type string `json:"type"`
				Name string `json:"name"`
			}
			if json.Unmarshal([]byte(body), &req) == nil {
				if req.Type != "" {
					contentsType = req.Type
				}
				if req.Name != "" {
					name = jsonSafe(req.Name)
				}
			}
			if contentsType != "directory" && contentsType != "notebook" && contentsType != "file" {
				contentsType = "file"
			}
			resp := fmt.Sprintf(`{"name":%q,"path":%q,"type":%q}`, name, rel, contentsType)
			respondExtra(w, r, l, body, 201, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && (p == "/tree" || strings.HasPrefix(p, "/tree/")):
			respondExtra(w, r, l, body, 200, "text/html; charset=utf-8", jupyterTreePage, nil, extra)
		case r.Method == http.MethodGet && p == "/metrics":
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", jupyterMetrics, nil, extra)
		case r.Method == http.MethodGet && (p == "/nbclassic" || strings.HasPrefix(p, "/nbclassic/") || p == "/lab" || strings.HasPrefix(p, "/lab/")):
			respondExtra(w, r, l, body, 200, "text/html; charset=utf-8", jupyterLabPage, nil, extra)
		case r.Method == http.MethodGet && p == "/status":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"started":true,"running":true}`, nil, extra)
		default:
			respondExtra(w, r, l, body, 404, jsonContentType(r), `{"error":"not found","code":404,"message":"Not Found"}`, nil, extra)
		}
	})
}
