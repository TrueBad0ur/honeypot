package canary

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMatchPlainAndBase64Tokens(t *testing.T) {
	if hits := Match("Authorization: Bearer " + KubernetesToken); len(hits) == 0 || hits[0].ID != "k8s-kubeconfig-admin" {
		t.Fatalf("plain match = %+v", hits)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2"))
	if hits := Match("token=" + encoded); len(hits) == 0 || hits[0].ID != "telegram-bot-token" {
		t.Fatalf("base64 match = %+v", hits)
	}
	if hits := Match("no secrets here"); len(hits) != 0 {
		t.Fatalf("unexpected match = %+v", hits)
	}
}

func TestKubeconfigAndRequestHost(t *testing.T) {
	kc := Kubeconfig("185.210.153.154:8080")
	if !strings.Contains(kc, "server: https://185.210.153.154:6443") || !strings.Contains(kc, "token: "+KubernetesToken) {
		t.Fatalf("kubeconfig = %s", kc)
	}
	req := httptest.NewRequest(http.MethodGet, "https://honeypot.example:8443/", nil)
	req.Host = "honeypot.example:8443"
	if got := RequestHost(req); got != "honeypot.example" {
		t.Fatalf("request host = %q", got)
	}
	t.Setenv("HONEYPOT_PUBLIC_HOST", "https://203.0.113.10:6443")
	if got := PublicHost(); got != "203.0.113.10" {
		t.Fatalf("public host = %q", got)
	}
}

func TestDockerEtcdConfigsAndTokens(t *testing.T) {
	if hits := Match("X-Registry-Auth: " + DockerToken); len(hits) == 0 || hits[0].ID != "docker-registry-token" {
		t.Fatalf("docker token match = %+v", hits)
	}
	if hits := Match("ETCDCTL_USER=root:" + EtcdToken); len(hits) == 0 || hits[0].ID != "etcd-admin-token" {
		t.Fatalf("etcd token match = %+v", hits)
	}
	dc := DockerConfig("185.210.153.154:2375")
	auth := base64.StdEncoding.EncodeToString([]byte("admin:" + DockerToken))
	if !strings.Contains(dc, `"185.210.153.154:2375"`) || !strings.Contains(dc, auth) {
		t.Fatalf("docker config = %s", dc)
	}
	if nc := Netrc("185.210.153.154"); !strings.Contains(nc, "machine 185.210.153.154") || !strings.Contains(nc, "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3") || !strings.Contains(nc, EtcdToken) {
		t.Fatalf("netrc = %s", nc)
	}
	if gc := GitCredentials("185.210.153.154"); gc != "http://admin:a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3@185.210.153.154:8080/\n" {
		t.Fatalf("git credentials = %q", gc)
	}
	if lc := LiteLLMConfig("185.210.153.154"); !strings.Contains(lc, "http://185.210.153.154:4000/v1") || !strings.Contains(lc, "sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c") {
		t.Fatalf("litellm config = %s", lc)
	}
	if ec := EtcdConfig("185.210.153.154"); !strings.Contains(ec, "ETCDCTL_ENDPOINTS=http://185.210.153.154:2379") || !strings.Contains(ec, "root:"+EtcdToken) {
		t.Fatalf("etcd config = %s", ec)
	}
}
