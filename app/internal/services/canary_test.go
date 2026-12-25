package services

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ssh-honeypot/internal/canary"
)

func TestCanaryTokenReuseDetection(t *testing.T) {
	log, dir := testLog(t)
	called := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		_, _ = io.WriteString(w, "ok")
	})
	h := withCanary(log, "kubernetes", "https", next)
	req := httptest.NewRequest(http.MethodGet, "https://185.210.153.154:6443/api/v1/secrets", nil)
	req.RemoteAddr = "198.51.100.77:40123"
	req.Host = "185.210.153.154:6443"
	req.Header.Set("Authorization", "Bearer "+canary.KubernetesToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || called != 1 {
		t.Fatalf("handler = %d called=%d", rec.Code, called)
	}
	// Same token, IP and target service is deduplicated to one canary event.
	req2 := httptest.NewRequest(http.MethodGet, "https://185.210.153.154:6443/api/v1/pods", nil)
	req2.RemoteAddr = "198.51.100.77:40123"
	req2.Header.Set("Authorization", "Bearer "+canary.KubernetesToken)
	h.ServeHTTP(httptest.NewRecorder(), req2)

	evs := readEvents(t, dir, "canary")
	if len(evs) != 1 {
		t.Fatalf("canary events = %d: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Extra["canary_id"] != "k8s-kubeconfig-admin" || ev.Extra["target_service"] != "kubernetes" || ev.Extra["canary_source"] == "" {
		t.Fatalf("canary event = %+v", ev)
	}
	if ev.Response != "canary token reused in kubernetes request" {
		t.Fatalf("canary response = %q", ev.Response)
	}

	// A token in a body is detected on another service.
	body := `{"token":"7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d"}`
	req3 := httptest.NewRequest(http.MethodPost, "http://185.210.153.154:8080/api/login", strings.NewReader(body))
	req3.RemoteAddr = "198.51.100.78:40123"
	req3.Header.Set("Content-Type", "application/json")
	withCanary(log, "jenkins", "http", next).ServeHTTP(httptest.NewRecorder(), req3)
	evs = readEvents(t, dir, "canary")
	if len(evs) != 2 || evs[1].Extra["canary_id"] != "jupyter-token" || evs[1].Extra["target_service"] != "jenkins" {
		t.Fatalf("body canary events = %+v", evs)
	}
}

func TestCanaryBodyAndQueryPreserved(t *testing.T) {
	log, dir := testLog(t)
	var gotBody string
	h := withCanary(log, "jenkins", "http", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = io.WriteString(w, "ok")
	}))
	req := httptest.NewRequest(http.MethodPost, "http://example.test/script?token=a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3", strings.NewReader("script=println(1)"))
	req.RemoteAddr = "198.51.100.79:5555"
	req.Host = "example.test"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || gotBody != "script=println(1)" {
		t.Fatalf("body preserved = %d %q", rec.Code, gotBody)
	}
	evs := readEvents(t, dir, "canary")
	if len(evs) != 1 || evs[0].Extra["canary_id"] != "jenkins-admin-token" || evs[0].Extra["target_service"] != "jenkins" {
		t.Fatalf("query canary events = %+v", evs)
	}
}

func TestCanaryDockerAndBasicAuthDetection(t *testing.T) {
	log, dir := testLog(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })

	registryAuth := base64.StdEncoding.EncodeToString([]byte(`{"username":"admin","password":"` + canary.DockerToken + `"}`))
	req := httptest.NewRequest(http.MethodPost, "http://185.210.153.154:2375/images/create?fromImage=private/app", nil)
	req.RemoteAddr = "198.51.100.80:40000"
	req.Header.Set("X-Registry-Auth", registryAuth)
	withCanary(log, "docker", "http", next).ServeHTTP(httptest.NewRecorder(), req)

	basicJenkins := base64.StdEncoding.EncodeToString([]byte("admin:a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"))
	req2 := httptest.NewRequest(http.MethodGet, "http://185.210.153.154:8080/api/json", nil)
	req2.RemoteAddr = "198.51.100.81:40000"
	req2.Header.Set("Authorization", "Basic "+basicJenkins)
	withCanary(log, "jenkins", "http", next).ServeHTTP(httptest.NewRecorder(), req2)

	basicEtcd := base64.StdEncoding.EncodeToString([]byte("root:" + canary.EtcdToken))
	req3 := httptest.NewRequest(http.MethodGet, "http://185.210.153.154:2379/v2/keys/", nil)
	req3.RemoteAddr = "198.51.100.82:40000"
	req3.Header.Set("Authorization", "Basic "+basicEtcd)
	withCanary(log, "etcd", "http", next).ServeHTTP(httptest.NewRecorder(), req3)

	evs := readEvents(t, dir, "canary")
	if len(evs) != 3 {
		t.Fatalf("canary events = %d: %+v", len(evs), evs)
	}
	want := []struct{ id, service string }{
		{"docker-registry-token", "docker"},
		{"jenkins-admin-token", "jenkins"},
		{"etcd-admin-token", "etcd"},
	}
	for i, w := range want {
		if evs[i].Extra["canary_id"] != w.id || evs[i].Extra["target_service"] != w.service {
			t.Fatalf("event %d = %+v, want %+v", i, evs[i].Extra, w)
		}
	}
}

func TestCanaryKubeconfigEndpoints(t *testing.T) {
	t.Setenv("HONEYPOT_PUBLIC_HOST", "185.210.153.154")
	log, _ := testLog(t)
	jen := JenkinsHandler(log)
	req := httptest.NewRequest(http.MethodGet, "http://185.210.153.154:8080/.kube/config", nil)
	req.Host = "185.210.153.154:8080"
	rec := httptest.NewRecorder()
	jen.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "server: https://185.210.153.154:6443") || !strings.Contains(rec.Body.String(), canary.KubernetesToken) {
		t.Fatalf("jenkins kubeconfig = %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "http://185.210.153.154:8080/.docker/config.json", nil)
	req.Host = "185.210.153.154:8080"
	rec = httptest.NewRecorder()
	jen.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"185.210.153.154:2375"`) {
		t.Fatalf("jenkins docker config = %d %s", rec.Code, rec.Body.String())
	}
	jup := JupyterHandler(log)
	req = httptest.NewRequest(http.MethodGet, "http://185.210.153.154:8888/root/.kube/config", nil)
	req.Host = "185.210.153.154:8888"
	rec = httptest.NewRecorder()
	jup.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), canary.KubernetesToken) {
		t.Fatalf("jupyter kubeconfig = %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "http://185.210.153.154:8888/etc/etcd/etcd.conf", nil)
	req.Host = "185.210.153.154:8888"
	rec = httptest.NewRecorder()
	jup.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ETCDCTL_ENDPOINTS=http://185.210.153.154:2379") || !strings.Contains(rec.Body.String(), "root:"+canary.EtcdToken) {
		t.Fatalf("jupyter etcd config = %d %s", rec.Code, rec.Body.String())
	}
	kube := KubernetesAPIHandler(log)
	req = httptest.NewRequest(http.MethodPost, "https://185.210.153.154:6443/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///etc/kubernetes/admin.conf"}}`))
	req.Host = "185.210.153.154:6443"
	rec = httptest.NewRecorder()
	kube.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "server: https://185.210.153.154:6443") || !strings.Contains(rec.Body.String(), canary.KubernetesToken) {
		t.Fatalf("kube kubeconfig MCP = %d %s", rec.Code, rec.Body.String())
	}
}
