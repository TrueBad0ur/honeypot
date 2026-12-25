package services

import (
	"strings"
	"testing"

	"ssh-honeypot/internal/canary"
)

func TestBotProbeRoutes(t *testing.T) {
	log, _ := testLog(t)
	etcd := EtcdHandler(log)
	for _, tc := range []struct {
		method, path, want string
	}{
		{"GET", "/", `"etcdserver":"3.5.15"`},
		{"GET", "/v2/members", `"members"`},
		{"GET", "/v2/stats/self", `"state":"StateLeader"`},
		{"GET", "/v2/stats/store", `"getsSuccess"`},
		{"GET", "/v2/machines", `127.0.0.1:2379`},
		{"POST", "/v3/cluster/member/list", `"etcd-0"`},
	} {
		rec := request(t, etcd, tc.method, tc.path, "")
		if rec.Code != 200 {
			t.Fatalf("etcd %s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("etcd %s %s missing %q: %s", tc.method, tc.path, tc.want, rec.Body.String())
		}
	}

	jup := JupyterHandler(log)
	for _, target := range []string{"/app-ads.txt", "/version", "/mcp", "/mcp/", "/api/mcp"} {
		rec := request(t, jup, "GET", target, "")
		if rec.Code != 200 {
			t.Fatalf("jupyter GET %s = %d %s", target, rec.Code, rec.Body.String())
		}
	}
	rec := request(t, jup, "GET", "/sse", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(rec.Body.String(), "event: endpoint") {
		t.Fatalf("jupyter SSE = %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = request(t, jup, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"name":"jupyter-server"`) ||
		!strings.Contains(rec.Body.String(), "jupyter_read_file") || !strings.Contains(rec.Body.String(), "file:///etc/shadow") {
		t.Fatalf("jupyter MCP initialize = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, jup, "POST", "/api/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"jupyter_list_files"}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Jupyter MCP tool jupyter_list_files") ||
		!strings.Contains(rec.Body.String(), "cloud-credentials.json") {
		t.Fatalf("jupyter MCP call = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, jup, "POST", "/mcp", `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file:///etc/shadow"}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "root:$6$9f4c2a7e1b6d4a8f") {
		t.Fatalf("jupyter MCP resource read = %d %s", rec.Code, rec.Body.String())
	}

	comfy := ComfyUIHandler(log)
	rec = request(t, comfy, "GET", "/history/prompt-123", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"prompt-123"`) ||
		!strings.Contains(rec.Body.String(), "ComfyUI_00001_.png") ||
		!strings.Contains(rec.Body.String(), `"completed":true`) {
		t.Fatalf("comfy history id = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, comfy, "GET", "/api/history/prompt-123", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"prompt-123"`) {
		t.Fatalf("comfy api history id = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, comfy, "GET", "/api/jobs?limit=100", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"jobs"`) {
		t.Fatalf("comfy jobs = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, comfy, "POST", "/api/jobs/prompt-123/cancel", "{}")
	if rec.Code != 200 {
		t.Fatalf("comfy cancel job = %d %s", rec.Code, rec.Body.String())
	}

	docker := DockerHandler(log)
	rec = request(t, docker, "GET", "/", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Docker Engine API") {
		t.Fatalf("docker root = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, docker, "GET", "/favicon.ico", "")
	if rec.Code != 204 {
		t.Fatalf("docker favicon = %d", rec.Code)
	}
	rec = request(t, docker, "GET", "/sse", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("docker sse = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = request(t, docker, "GET", "/mcp", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "docker-engine") || !strings.Contains(rec.Body.String(), "docker_inspect_secret") {
		t.Fatalf("docker mcp = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, docker, "POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"docker_inspect_secret","arguments":{"name":"registry_token"}}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), canary.DockerToken) {
		t.Fatalf("docker mcp secret = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, docker, "POST", "/v1.26/containers/abc123/attach?stderr=1&stdout=1&stream=1", "")
	if rec.Code != 101 {
		t.Fatalf("docker attach = %d %s", rec.Code, rec.Body.String())
	}

	rec = request(t, KubernetesAPIHandler(log), "GET", "/", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"/api"`) {
		t.Fatalf("kube root = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, KubeletHandler(log), "GET", "/", "")
	if rec.Code != 200 {
		t.Fatalf("kubelet root = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, OllamaHandler(log), "GET", "/favicon.ico", "")
	if rec.Code != 204 {
		t.Fatalf("ollama favicon = %d", rec.Code)
	}

	pref := withHTTPProbes(log, "jupyter", "http", jup)
	rec = request(t, pref, "PRI", "*", "")
	if rec.Code != 200 {
		t.Fatalf("PRI * = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, pref, "GET", "/@vite/client", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "createHotContext") {
		t.Fatalf("vite client = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, pref, "GET", "/@id/__vite-browser-external:NxTest?import", "")
	if rec.Code != 200 {
		t.Fatalf("vite id = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, pref, "GET", "/@fs/etc/passwd", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "root:x:0:0:root:/root:/bin/bash") {
		t.Fatalf("vite fs = %d %s", rec.Code, rec.Body.String())
	}
}

func TestJenkinsAndKubernetesAdaptations(t *testing.T) {
	log, _ := testLog(t)
	jen := JenkinsHandler(log)
	for _, tc := range []struct {
		path, want string
	}{
		{"/.env", "TELEGRAM_BOT_TOKEN="},
		{"/.env.bak", "GITHUB_TOKEN="},
		{"/.env.backup", "JENKINS_ADMIN_TOKEN="},
		{"/php/.env", "TELEGRAM_BOT_TOKEN="},
		{"/api/.env.local", "JENKINS_ADMIN_TOKEN="},
		{"/compose/.env", "OPENAI_API_KEY="},
		{"/database.yml", "adapter: postgresql"},
		{"/app.json", "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},
		{"/.env_production", "JENKINS_ADMIN_TOKEN="},
		{"/.git/config", "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},
		{"/.git/refs/heads/main", "a1b2c3d4e5f6"},
		{"/.git/refs/heads/master", "a1b2c3d4e5f6"},
		{"/.git/logs/HEAD", "clone:"},
		{"/.git/index", "DIRC"},
		{"/.git/info/packs", "pack-"},
		{"/.git/objects/pack/", "PACK"},
		{"/.git/packed-refs", "refs/heads/main"},
		{"/git-credentials", "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},
		{"/.aws/credentials", "AKIA7F3A9C2E1B6D4A8F"},
		{"/.aws/config", "region = us-east-1"},
		{"/config/secrets.yml", "litellm_master_key"},
		{"/config/database.php", "DB_PASSWORD"},
		{"/wp-config.php.bak", "DB_NAME"},
		{"/backup.sql", "CREATE TABLE"},
		{"/phpinfo.php", "PHP Version 8.2.18"},
		{"/actuator/env", "JENKINS_ADMIN_TOKEN"},
		{"/actuator/logfile", "Loaded credentials"},
		{"/api/auth/status", `"authenticated":false`},
		{"/api/login/v1/models", "gpt-4o"},
		{"/.git/HEAD", "ref: refs/heads/main"},
		{"/.git-credentials", "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},
		{"/..%2F..%2F..%2Fetc%2Fpasswd", "root:x:0:0:root:/root:/bin/bash"},
		{"/actuator/health", `"status":"UP"`},
		{"/mcp", "jenkins-controller"},
		{"/mcp/", "jenkins_list_credentials"},
		{"/api/mcp", "secret://telegram/bot_token"},
	} {
		rec := request(t, jen, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("jenkins GET %s = %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}
	rec := request(t, jen, "GET", "/sse", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("jenkins SSE = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = request(t, jen, "POST", "/api/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jenkins_list_credentials"}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "TELEGRAM_BOT_TOKEN=") {
		t.Fatalf("jenkins MCP call = %d %s", rec.Code, rec.Body.String())
	}

	kube := KubernetesAPIHandler(log)
	for _, tc := range []struct {
		path, want string
	}{
		{"/mcp", "kubernetes-apiserver"},
		{"/mcp/", "k8s_list_secrets"},
		{"/api/mcp", "secret://prod/telegram-bot-token"},
	} {
		rec := request(t, kube, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("kube GET %s = %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}
	rec = request(t, kube, "GET", "/sse", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("kube SSE = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = request(t, kube, "POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"k8s_get_secret","arguments":{"namespace":"prod","name":"telegram-bot-token"}}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "TELEGRAM_BOT_TOKEN=") {
		t.Fatalf("kube MCP get secret = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, kube, "POST", "/api/mcp", `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"secret://prod/telegram-bot-token"}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "TELEGRAM_BOT_TOKEN=") {
		t.Fatalf("kube MCP resource = %d %s", rec.Code, rec.Body.String())
	}
}
