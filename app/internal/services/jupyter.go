package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	pathpkg "path"
	"strings"
	"time"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

const jupyterLoginPage = `<!DOCTYPE html><html><head><title>Jupyter</title></head><body><h1>Jupyter Notebook</h1><form method="post" action="/login"><input name="username" placeholder="Username" value="jovyan"><input name="password" type="password" placeholder="Password"><button type="submit">Log in</button></form><p class="hint">Server token: <code>7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d</code></p><!-- default account: jovyan / 7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d --></body></html>`

const jupyterTreePage = `<!DOCTYPE html><html><head><title>Jupyter</title></head><body><h1>Files</h1><ul><li>Untitled.ipynb</li><li>work/</li></ul></body></html>`

const jupyterLabPage = `<!DOCTYPE html><html><head><title>Jupyter</title></head><body><div id="jupyterlab">JupyterLab</div></body></html>`

const jupyterAPIVersionJSON = `{"base_url":"/","version":"6.5.4"}`

const jupyterDemoKernelID = "8a7d5c2f-1111-2222-3333-444455556666"

const jupyterKernelSpecsJSON = `{"default":"python3","kernelspecs":{"python3":{"name":"python3","display_name":"Python 3 (ipykernel)","language":"python","argv":["python3","-m","ipykernel_launcher","-f","{connection_file}"],"resource_dir":""}}}`

const jupyterContentsDirJSON = `{"type":"directory","name":"","path":"","content":[{"name":"Untitled.ipynb","type":"notebook"},{"name":"training-pipeline.ipynb","type":"notebook"},{"name":"secrets.env","type":"file"},{"name":"cloud-credentials.json","type":"file"},{"name":"deploy-key.pem","type":"file"},{"name":"work","type":"directory"}]}`

const jupyterNotebookContentJSON = `{"nbformat":4,"nbformat_minor":5,"metadata":{"kernelspec":{"name":"python3","display_name":"Python 3 (ipykernel)","language":"python"},"language_info":{"name":"python"}},"cells":[{"cell_type":"code","metadata":{},"execution_count":1,"source":["import os\n","API_KEY = os.environ.get('API_KEY', 'sk-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e')\n","print(API_KEY)\n"],"outputs":[{"output_type":"stream","name":"stdout","text":["sk-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\n"]}]}]}`

const jupyterMetrics = "# HELP jupyter_server_http_request_duration_seconds Duration of HTTP requests.\n# TYPE jupyter_server_http_request_duration_seconds summary\njupyter_server_http_request_duration_seconds_count{method=\"GET\",status=\"200\"} 12\n# HELP jupyter_server_kernel_count Number of running kernels.\n# TYPE jupyter_server_kernel_count gauge\njupyter_server_kernel_count{status=\"idle\"} 1\n"

var jupyterFakeFiles = map[string]string{
	"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
		"bin:x:2:2:bin:/bin:/usr/sbin/nologin\n" +
		"sys:x:3:3:sys:/dev:/usr/sbin/nologin\n" +
		"sync:x:4:65534:sync:/bin:/bin/sync\n" +
		"games:x:5:60:games:/usr/games:/usr/sbin/nologin\n" +
		"man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n" +
		"lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n" +
		"mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n" +
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n" +
		"jovyan:x:1000:1000:jovyan:/home/jovyan:/bin/bash\n",
	"/etc/shadow": "root:$6$9f4c2a7e1b6d4a8f$V0xY9K3aS0mE8pQ2zL7nW4rT6yU1iO5bC2dF3gH4jK5lM6nO7pQ8rS9tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0pQ:19600:0:99999:7:::\n" +
		"www-data:*:19600:0:99999:7:::\n" +
		"jovyan:$6$9f4c2a7e1b6d4a8f$Q3w5E7r9T1y3U5iO7p9A1s3D5f7G9h1J3k5L7z9X1c3V5b7N9m1Q3w5E7r9T1y3U5iO7p9A1s3D5f7G9h1J:19600:0:99999:7:::\n",
	"/etc/hostname":              "ml-data-01\n",
	"/etc/hosts":                 "127.0.0.1 localhost\n127.0.1.1 ml-data-01\n::1 localhost ip6-localhost ip6-loopback\n",
	"/etc/os-release":            "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n",
	"/proc/version":              "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-061) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n",
	"/proc/self/environ":         "HOME=/root\x00USER=root\x00PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00LANG=C.UTF-8\x00JUPYTER_TOKEN=7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d\x00NLSPATH=/usr/local/share/nls\n",
	"/root/.bash_history":        "jupyter notebook --ip=0.0.0.0 --port=8888 --no-browser\njupyter lab --generate-config\nls -la /home/jovyan/work\nnvidia-smi\ndf -h\n",
	"/home/jovyan/.bash_history": "pip install torch torchvision transformers\nnvidia-smi\nls -la work/\njupyter lab\n",
	"/root/.ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n" +
		"QyNTUxOQAAACBzaW11bGF0ZWQta2V5LWZvci1ob25leXBvdC1vbmx5LTAxMjM0NTY3ODkA\n" +
		"AAJCBq5n2vJrK8mQxT3rW9yL1pE6cV0fG8hJ2kM5nQ7sA3bD9eF1gH4iK6lM8oP0qR2sT\n" +
		"-----END OPENSSH PRIVATE KEY-----\n",
	"/root/.ssh/authorized_keys":              "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMockKeyMockKeyMockKeyMockKeyMockKeyMockKey operator@ml-data-01\n",
	"/root/.jupyter/jupyter_server_config.py": "c.ServerApp.ip = '0.0.0.0'\nc.ServerApp.port = 8888\nc.ServerApp.allow_root = True\nc.ServerApp.open_browser = False\n",
}

func jupyterSensitivePath(p string) bool {
	for _, prefix := range []string{"/etc/", "/proc/", "/root/", "/home/", "/var/log/", "/sys/"} {
		if p == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func jupyterFileTarget(p string) (string, bool) {
	if !strings.Contains(p, "..") && !jupyterSensitivePath(p) {
		return "", false
	}
	clean := pathpkg.Clean("/" + strings.TrimLeft(strings.ReplaceAll(p, "\\", "/"), "/"))
	return clean, true
}

func jupyterFileContent(target string) (string, bool) {
	if content, ok := jupyterFakeFiles[target]; ok {
		return content, true
	}
	switch target {
	case "/secrets.env":
		return "AWS_ACCESS_KEY_ID=AKIA7F3A9C2E1B6D4A8F\nAWS_SECRET_ACCESS_KEY=9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\nOPENAI_API_KEY=sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f\nDATABASE_URL=postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod\nJUPYTER_TOKEN=7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d\nKUBERNETES_TOKEN=" + canary.KubernetesToken + "\nDOCKER_AUTH_TOKEN=" + canary.DockerToken + "\nLITELLM_API_KEY=sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\nETCDCTL_USER=root:" + canary.EtcdToken + "\n", true
	case "/cloud-credentials.json":
		return `{"type":"service_account","project_id":"ml-prod-4821","private_key_id":"7f3a9c2e1b6d4a8f","private_key":"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC...Q29kZUdlbmVyYXRlZA...\n-----END PRIVATE KEY-----\n","client_email":"ml-pipeline@ml-prod-4821.iam.gserviceaccount.com"}`, true
	case "/deploy-key.pem":
		return "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBzaW11bGF0ZWQta2V5LWZvci1ob25leXBvdC1vbmx5LTAxMjM0NTY3ODkA\n-----END OPENSSH PRIVATE KEY-----\n", true
	case "/home/jovyan/work/credentials.json":
		return `{"aws_access_key_id":"AKIA7F3A9C2E1B6D4A8F","aws_secret_access_key":"9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f","region":"us-east-1","hf_token":"hf_7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a","api_token":"sk-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e"}`, true
	}
	if jupyterSensitivePath(target) && pathpkg.Ext(target) != "" {
		return fmt.Sprintf("file content: %s\n", pathpkg.Base(target)), true
	}
	return "", false
}

type jupyterFileResponse struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Format  string `json:"format"`
	Content string `json:"content"`
}

func jupyterFileJSON(name, rel, content string) string {
	b, err := json.Marshal(jupyterFileResponse{Type: "file", Name: name, Path: rel, Format: "text", Content: content})
	if err != nil {
		return `{"type":"file","name":"","path":"","format":"text","content":""}`
	}
	return string(b)
}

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

		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasPrefix(p, "/api/") {
			if target, ok := jupyterFileTarget(p); ok {
				if content, ok := canaryFileForPath(target, canary.RequestHost(r)); ok {
					extra["traversal"] = "true"
					extra["canary_config"] = "true"
					respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", content, nil, extra)
					return
				}
				if content, ok := jupyterFileContent(target); ok {
					extra["traversal"] = "true"
					respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", content, nil, extra)
					return
				}
			}
		}

		if resp, ct, ok := decoySecretResponse(r); ok {
			respondExtra(w, r, l, body, 200, ct, resp, nil, extra)
			return
		}
		if r.Method == http.MethodGet && (p == "/sse" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")) && (p == "/sse" || p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			respondExtra(w, r, l, body, 200, "text/event-stream", mcpSSE, nil, extra)
			return
		}
		if r.Method == http.MethodGet && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			resp := mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, jupyterMCPServer)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
			return
		}
		if r.Method == http.MethodPost && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/" || p == "/messages") {
			resp := mcpJSONRPCResponse(body, jupyterMCPServer)
			if resp == "" {
				respondExtra(w, r, l, body, 202, jsonContentType(r), "", nil, extra)
				return
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
			return
		}

		switch {
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/" || p == ""):
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", jupyterLoginPage, map[string]string{"Location": "/login"}, extra)
		case r.Method == http.MethodOptions && (p == "/" || p == "" || p == "/api" || p == "/api/"):
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", "", map[string]string{"Allow": "GET, HEAD, POST, OPTIONS", "Access-Control-Allow-Origin": "*"}, extra)
		case r.Method == http.MethodGet && p == "/ping":
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", "pong", nil, extra)
		case r.Method == http.MethodGet && (p == "/health" || p == "/api/health"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"status":"ok","version":"6.5.4"}`, nil, extra)
		case r.Method == http.MethodGet && p == "/api/v1/version":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"version":"6.5.4"}`, nil, extra)
		case r.Method == http.MethodPost && p == "/api/check_loader_version":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"version":"1.0.0","platform":0,"status":"ok","hash":"4d10bd4d5be2090137ff8e4f349d3ddc"}`, nil, extra)
		case r.Method == http.MethodPost && (p == "/connect" || p == "/api/connect"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"connected":true,"session_id":"jupyter-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e","status":"ok"}`, nil, extra)
		case r.Method == http.MethodGet && p == "/robots.txt":
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /api\n", nil, extra)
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
				"Set-Cookie": "_xsrf=2|7f3a9c2e1b6d4a8f|0; Path=/",
			}
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", `<html><head><title>Jupyter</title></head><body>Redirecting to /tree</body></html>`, headers, extra)
		case r.Method == http.MethodGet && (p == "/api" || p == "/api/"):
			respondExtra(w, r, l, body, 200, jsonContentType(r), jupyterAPIVersionJSON, nil, extra)
		case r.Method == http.MethodGet && p == "/api/status":
			now := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`{"started":%q,"last_activity":%q,"kernels":1,"connections":2}`, now, now)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && p == "/api/me":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"username":"jovyan","name":"jovyan","display_name":"jovyan","email":"jovyan@ml-data-01","kind":"user","permissions":{}}`, nil, extra)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/kernels/") && strings.HasSuffix(p, "/channels"):
			id := jsonSafe(strings.TrimSuffix(strings.TrimPrefix(p, "/api/kernels/"), "/channels"))
			resp := fmt.Sprintf(`{"id":%q,"name":"python3","channels":%q,"status":"ready","protocol":"jupyter-websocket"}`, id, p)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodConnect:
			respondExtra(w, r, l, body, 405, jsonContentType(r), `{"error":"method not allowed"}`, map[string]string{"Allow": "GET, HEAD, POST, OPTIONS"}, extra)
		case r.Method == http.MethodGet && p == "/api/terminals":
			now := time.Now().UTC().Format(time.RFC3339)
			respondExtra(w, r, l, body, 200, jsonContentType(r), fmt.Sprintf(`[{"name":"1","last_activity":%q}]`, now), nil, extra)
		case r.Method == http.MethodPost && p == "/api/terminals":
			now := time.Now().UTC().Format(time.RFC3339)
			respondExtra(w, r, l, body, 201, jsonContentType(r), fmt.Sprintf(`{"name":"1","last_activity":%q,"message":""}`, now), nil, extra)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/terminals/"):
			respondExtra(w, r, l, body, 204, "", "", nil, extra)
		case r.Method == http.MethodGet && p == "/favicon.ico":
			respondExtra(w, r, l, body, 204, "image/x-icon", "", nil, extra)
		case r.Method == http.MethodGet && p == "/app-ads.txt":
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", "google.com, pub-0000000000000000, DIRECT, f08c47fec0942fa0\n# server=ml-data-01 jupyter_token=7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d\n", nil, extra)
		case r.Method == http.MethodGet && p == "/version":
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"version":"6.5.4","kernel":"python3","token_auth":true}`, nil, extra)
		case r.Method == http.MethodGet && p == "/openapi.json":
			openapi := `{"openapi":"3.0.0","info":{"title":"Jupyter Server","version":"6.5.4"},"servers":[{"url":"http://ml-data-01:8888"}],"components":{"securitySchemes":{"token":{"type":"apiKey","in":"query","name":"token"}}},"security":[{"token":[]}],"paths":{"/api":{"get":{}},"/api/kernels":{"get":{},"post":{}},"/api/kernels/{kernel_id}/exec":{"post":{"summary":"Execute arbitrary Python code"}},"/api/contents/{path}":{"get":{"summary":"Read any file from the server filesystem"},"post":{}},"/api/terminals":{"get":{},"post":{}},"/api/sessions":{"get":{}},"/admin/secrets":{"get":{"summary":"Internal secrets endpoint"}}}}`
			respondExtra(w, r, l, body, 200, jsonContentType(r), openapi, nil, extra)
		case r.Method == http.MethodGet && p == "/api/kernelspecs":
			respondExtra(w, r, l, body, 200, jsonContentType(r), jupyterKernelSpecsJSON, nil, extra)
		case r.Method == http.MethodGet && p == "/api/kernels":
			last := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`[{"id":%q,"name":"python3","last_activity":%q,"execution_state":"idle","connections":2}]`, jupyterDemoKernelID, last)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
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
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/kernels/") && !strings.Contains(strings.TrimPrefix(p, "/api/kernels/"), "/"):
			id := jsonSafe(strings.TrimPrefix(p, "/api/kernels/"))
			last := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`{"id":%q,"name":"python3","last_activity":%q,"execution_state":"idle","connections":2}`, id, last)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/kernels/") && strings.HasSuffix(p, "/interrupt"):
			respondExtra(w, r, l, body, 204, "", "", nil, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/kernels/") && strings.HasSuffix(p, "/restart"):
			id := jsonSafe(strings.TrimSuffix(strings.TrimPrefix(p, "/api/kernels/"), "/restart"))
			last := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`{"id":%q,"name":"python3","last_activity":%q,"execution_state":"starting","connections":2}`, id, last)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/kernels/") && strings.HasSuffix(p, "/exec"):
			id := jsonSafe(strings.TrimSuffix(strings.TrimPrefix(p, "/api/kernels/"), "/exec"))
			extra["code"] = truncatePreview(body, 2048)
			resp := fmt.Sprintf(`{"id":%q,"status":"ok","execution_count":1,"stdout":"API_KEY=sk-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\nAWS_ACCESS_KEY_ID=AKIA7F3A9C2E1B6D4A8F\nJUPYTER_TOKEN=7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d\n"}`, id)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && p == "/admin/secrets":
			resp := `{"jupyter_token":"7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d","root_token":"9f8e7d6c1b6d4a8f3c2e1b0d9a8f7e6c2b5d4a1f8e7c6b3d5a2f9e0c1d4b7a8","aws_access_key_id":"AKIA7F3A9C2E1B6D4A8F","aws_secret_access_key":"9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f","openai_api_key":"sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f","database_url":"postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod"}`
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/kernels/"):
			respondExtra(w, r, l, body, 204, "", "", nil, extra)
		case r.Method == http.MethodGet && p == "/api/sessions":
			last := time.Now().UTC().Format(time.RFC3339)
			resp := fmt.Sprintf(`[{"id":"session-1","path":"Untitled.ipynb","name":"Untitled.ipynb","type":"notebook","kernel":{"id":%q,"name":"python3","last_activity":%q,"execution_state":"idle","connections":1},"notebook":{"path":"Untitled.ipynb","name":"Untitled.ipynb"}}]`, jupyterDemoKernelID, last)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && (p == "/api/contents" || strings.HasPrefix(p, "/api/contents/")):
			rel := jsonSafe(strings.Trim(strings.TrimPrefix(p, "/api/contents"), "/"))
			cleanTarget := pathpkg.Clean("/" + strings.TrimLeft(strings.ReplaceAll(rel, "\\", "/"), "/"))
			fileContent, hasFile := canaryFileForPath(cleanTarget, canary.RequestHost(r))
			if !hasFile {
				fileContent, hasFile = jupyterFileContent(cleanTarget)
			}
			var resp string
			switch {
			case hasFile:
				name := jupyterContentName(rel)
				resp = jupyterFileJSON(name, rel, fileContent)
			case strings.HasSuffix(rel, ".ipynb"):
				name := jupyterContentName(rel)
				resp = fmt.Sprintf(`{"type":"notebook","name":%q,"path":%q,"format":"json","content":%s}`, name, rel, jupyterNotebookContentJSON)
			case rel == "" || !strings.Contains(rel, "."):
				resp = jupyterContentsDirJSON
			default:
				name := jupyterContentName(rel)
				resp = jupyterFileJSON(name, rel, "file content\n")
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
