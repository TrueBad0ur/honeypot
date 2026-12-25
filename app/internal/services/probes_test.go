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
		{"/config.xml", "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},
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

func TestLatestProbeAdaptations(t *testing.T) {
	log, _ := testLog(t)

	probed := withHTTPProbes(log, "game", "http", GameHandler(log))
	for _, tc := range []struct{ path, want string }{
		{"/node_modules/vite/package.json", `"name":"vite"`},
		{"/sitemap.xml", "<urlset"},
		{"/.well-known/security.txt", "Contact:"},
		{"/autodiscover/autodiscover.xml", "Autodiscover"},
		{"/ews/exchange.asmx", "ExchangeServices"},
		{"/phpmyadmin/", "Sign in"},
		{"/geoserver/web/", "GeoServer"},
		{"/wp-json", `"namespaces"`},
		{"/admin/v2/clusters", "clusters"},
		{"/cgi-bin/luci/;stok=/locale", "country"},
		{"/license.txt", "Copyright"},
		{"/site.zip", "PK"},
		{"/gameplay.", "GAME CAPTCHA"},
	} {
		rec := request(t, probed, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("probe GET %s = %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}
	rec := request(t, probed, "GET", "/(X(A))/:%E2%80%9D,1)%E2%80%A8", "")
	if rec.Code != 200 {
		t.Fatalf("nemesiis probe = %d %s", rec.Code, rec.Body.String())
	}

	astra := AstraHandler(log)
	rec = request(t, astra, "POST", "/messages", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "astra-gateway") {
		t.Fatalf("astra messages = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, astra, "POST", "/api/v1/functions/create", `{"name":"sys_f504585","content":"print(1)"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "sys_f504585") || !strings.Contains(rec.Body.String(), `"active"`) {
		t.Fatalf("astra functions create = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, astra, "POST", "/", `<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:Body/></SOAP-ENV:Envelope>`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "SOAP-ENV:Fault") {
		t.Fatalf("astra SOAP = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, astra, "GET", "/src/universalTouchGamepad.js", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "pollGamepad") {
		t.Fatalf("astra gamepad js = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, astra, "GET", "/phpinfo.php", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "PHP Version") {
		t.Fatalf("astra phpinfo = %d %s", rec.Code, rec.Body.String())
	}

	jen := JenkinsHandler(log)
	for _, tc := range []struct{ path, want string }{
		{"/.claude/.credentials.json", "claudeAiOauth"},
		{"/../../../../root/.claude/.credentials.json", "accessToken"},
		{"/root/.codex/auth.json", "OPENAI_API_KEY"},
		{"/jnlpJars/jenkins-cli.jar", "PK"},
		{"/manager/html", "Sign in"},
		{"/json/", `"mode":"NORMAL"`},
		{"/script/", "Script Console"},
		{"/api/v1/ping", `"status":"ok"`},
		{"/api/settings", "csrf_enabled"},
		{"/zc?action=getInfo", `"status":"ok"`},
	} {
		rec := request(t, jen, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("jenkins GET %s = %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}

	jup := JupyterHandler(log)
	rec = request(t, jup, "GET", "/api/me", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "jovyan") {
		t.Fatalf("jupyter api/me = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, jup, "GET", "/api/kernels/abc/channels?session_id=x", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "/channels") {
		t.Fatalf("jupyter channels = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, jup, "CONNECT", "/", "")
	if rec.Code != 405 {
		t.Fatalf("jupyter CONNECT = %d %s", rec.Code, rec.Body.String())
	}

	kube := KubernetesAPIHandler(log)
	for _, tc := range []struct{ path, want string }{
		{"/apis/rbac.authorization.k8s.io/v1/roles", "RoleList"},
		{"/login", "Kubernetes Dashboard"},
		{"/config.json", "api_key"},
	} {
		rec := request(t, kube, "GET", tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("kube GET %s = %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}

	litellm := LiteLLMHandler(log)
	rec = request(t, litellm, "GET", "/ai/site-profile.json", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "litellm-proxy") {
		t.Fatalf("litellm site profile = %d %s", rec.Code, rec.Body.String())
	}

	game := GameHandler(log)
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/version", `"service":"pong-captcha"`},
		{"GET", "/api/", `"status":"ok"`},
		{"GET", "/openapi.json", "Game Captcha"},
		{"POST", "/", "GAME CAPTCHA"},
	} {
		rec := request(t, game, tc.method, tc.path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("game %s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}
