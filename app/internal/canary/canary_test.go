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
	encoded := base64.StdEncoding.EncodeToString([]byte("123456789:AAH_simulated_bot_token_7f3a9c2e"))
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
