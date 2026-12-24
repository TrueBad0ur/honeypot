package services

import (
	"strings"
	"testing"
)

func TestNewProbeAdaptations(t *testing.T) {
	log, _ := testLog(t)

	astra := AstraHandler(log)
	for _, tc := range []struct{ path, want string }{
		{"/files/", "model-card.json"},
		{"/files/.env", "ASTRA_API_KEY"},
		{"/api/trpc/settings.ai?batch=1", "Astra 6.3"},
		{"/openapi.json", "/v1/chat/completions"},
		{"/mcp", "astra_chat_completion"},
	} {
		rec := request(t, astra, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("astra %s: %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}

	jenkins := JenkinsHandler(log)
	rec := request(t, jenkins, "POST", "/j_acegi_security_check", "j_username=admin&j_password=admin")
	if rec.Code != 302 {
		t.Fatalf("jenkins acegi login: %d", rec.Code)
	}
	for _, tc := range []struct{ path, want string }{
		{"/me/api/json", `"authenticated":true`},
		{"/asynchPeople/api/json", "admin"},
		{"/credentials/api/json", "jenkins-admin-token"},
		{"/config.xml", "admin-simulated-token"},
		{"/securityRealm/createAccount", "Sign in"},
	} {
		rec := request(t, jenkins, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("jenkins %s: %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}

	docker := DockerHandler(log)
	rec = requestWithHeaders(t, docker, "HEAD", "/v1.41/containers/abcdef123456/archive?path=%2Fu", "", nil)
	if rec.Code != 200 || rec.Header().Get("X-Docker-Container-Path-Stat") == "" {
		t.Fatalf("docker archive: %d headers=%v", rec.Code, rec.Header())
	}

	k8s := KubernetesAPIHandler(log)
	for _, tc := range []struct{ path, want string }{
		{"/apis/rbac.authorization.k8s.io", "APIGroup"},
		{"/api/v1/endpoints", "EndpointsList"},
		{"/.well-known/openid-configuration", "jwks_uri"},
	} {
		rec := request(t, k8s, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("k8s %s: %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}

	etcd := EtcdHandler(log)
	rec = request(t, etcd, "GET", "/..%2F..%2Fetc%2Fpasswd", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "root:x:0:0") {
		t.Fatalf("etcd traversal: %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, etcd, "GET", "/config.json", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "api_key") {
		t.Fatalf("etcd config.json: %d %s", rec.Code, rec.Body.String())
	}

	ollama := OllamaHandler(log)
	rec = request(t, ollama, "GET", "/api/mcp", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ollama") && !strings.Contains(rec.Body.String(), "Tools") && !strings.Contains(rec.Body.String(), "litellm") {
		t.Fatalf("ollama mcp: %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, ollama, "POST", "/api/exec", `{"command":"id"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "uid=0(root)") {
		t.Fatalf("ollama exec: %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, ollama, "GET", "/.env", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "OPENAI_API_KEY") {
		t.Fatalf("ollama env: %d %s", rec.Code, rec.Body.String())
	}

	jupyter := JupyterHandler(log)
	for _, tc := range []struct{ method, path, body, want string }{
		{"GET", "/ping", "", "pong"},
		{"GET", "/health", "", `"status":"ok"`},
		{"GET", "/api/v1/version", "", "6.5.4"},
		{"POST", "/connect", "{}", `"connected":true`},
	} {
		rec := request(t, jupyter, tc.method, tc.path, tc.body)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("jupyter %s %s: %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	game := GameHandler(log)
	rec = request(t, game, "GET", "/.env", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ASTRA_API_KEY") {
		t.Fatalf("game env: %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, game, "GET", "/game.js.map", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"version":3`) {
		t.Fatalf("game map: %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, game, "GET", "/RDWeb/Pages/en-US/login.aspx", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "RD Web Access") {
		t.Fatalf("RDWeb login: %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, game, "GET", "/RDWeb/Feed/webfeed.aspx", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "prod-desktop") {
		t.Fatalf("RDWeb feed: %d %s", rec.Code, rec.Body.String())
	}
}
