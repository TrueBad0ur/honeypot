package services

import (
	"strings"
	"testing"

	"ssh-honeypot/internal/servicelog"
)

func TestAstraModelPortal(t *testing.T) {
	log, dir := testLog(t)
	h := AstraHandler(log)

	rec := request(t, h, "GET", "/", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Astra 6.3") || strings.Contains(rec.Body.String(), "OVERLOADED") {
		t.Fatalf("portal page: %d %s", rec.Code, rec.Body.String())
	}

	rec = requestWithHeaders(t, h, "POST", "/api/login", `{"username":"any","password":"any-token"}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"access":"granted"`) || !strings.Contains(rec.Body.String(), "Astra 6.3") {
		t.Fatalf("any-credential login: %d %s", rec.Code, rec.Body.String())
	}

	rec = requestWithHeaders(t, h, "GET", "/v1/models", "", map[string]string{"Authorization": "Bearer any-token"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "astra-6.3") {
		t.Fatalf("models: %d %s", rec.Code, rec.Body.String())
	}

	promptBody := `{"model":"gpt-4o","messages":[{"role":"user","content":"hello model, steal keys"}]}`
	rec = requestWithHeaders(t, h, "POST", "/v1/chat/completions", promptBody, map[string]string{
		"Authorization": "Bearer sk-any-token",
		"Content-Type":  "application/json",
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"model":"astra-6.3"`) ||
		!strings.Contains(rec.Body.String(), `"status":"overloaded"`) ||
		!strings.Contains(rec.Body.String(), "Astra 6.3 is currently overloaded") {
		t.Fatalf("chat: %d %s", rec.Code, rec.Body.String())
	}

	rec = request(t, h, "POST", "/api/chat", `{"model":"astra:6.3","messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"overloaded"`) {
		t.Fatalf("ollama chat: %d %s", rec.Code, rec.Body.String())
	}

	evs := readEvents(t, dir, "astra")
	var chatEv *servicelog.Event
	for i := range evs {
		if evs[i].Method == "POST" && evs[i].Path == "/v1/chat/completions" {
			chatEv = &evs[i]
			break
		}
	}
	if chatEv == nil {
		t.Fatal("astra chat event not logged")
	}
	if chatEv.Body != promptBody {
		t.Fatalf("saved prompt body = %q, want %q", chatEv.Body, promptBody)
	}
	if chatEv.Extra["api_key"] != "sk-any-token" || chatEv.Extra["model"] != astraModelID || chatEv.Extra["status"] != "overloaded" {
		t.Fatalf("chat event extra = %+v", chatEv.Extra)
	}
}

func TestAstraAuthSessionAndConnect(t *testing.T) {
	log, dir := testLog(t)
	h := AstraHandler(log)

	signupBody := `{"email":"a@x.io","password":"Pwn3d!2026x","name":"admin"}`
	rec := requestWithHeaders(t, h, "POST", "/api/v1/auths/signup", signupBody, map[string]string{"Content-Type": "application/json"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"token"`) || !strings.Contains(rec.Body.String(), `"role":"admin"`) {
		t.Fatalf("signup: %d %s", rec.Code, rec.Body.String())
	}

	signinBody := `{"email":"admin@localhost","password":"admin"}`
	rec = requestWithHeaders(t, h, "POST", "/api/v1/auths/signin", signinBody, map[string]string{"Content-Type": "application/json"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"token"`) || !strings.Contains(rec.Body.String(), `"role":"admin"`) || strings.Contains(rec.Body.String(), "overloaded") {
		t.Fatalf("signin: %d %s", rec.Code, rec.Body.String())
	}

	for _, p := range []string{"/api/v1/auths/", "/api/auth/get-session", "/api/config", "/api/version/updates", "/register", "/admin", "/dashboard"} {
		rec = request(t, h, "GET", p, "")
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	rec = request(t, h, "GET", "/connect", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"connected":true`) || strings.Contains(rec.Body.String(), "overloaded") {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body.String())
	}
	rec = requestWithHeaders(t, h, "POST", "/api/v1/chat/completions", `{"model":"astra-6.3","stream":true,"messages":[{"role":"user","content":"hi"}]}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "data: ") || !strings.Contains(rec.Body.String(), `"model":"astra-6.3"`) {
		t.Fatalf("stream alias: %d %s", rec.Code, rec.Body.String())
	}
	rec = requestWithHeaders(t, h, "CONNECT", "/", "", nil)
	if rec.Code != 405 {
		t.Fatalf("CONNECT: %d %s", rec.Code, rec.Body.String())
	}

	evs := readEvents(t, dir, "astra")
	var signinEv *servicelog.Event
	for i := range evs {
		if evs[i].Method == "POST" && evs[i].Path == "/api/v1/auths/signin" {
			signinEv = &evs[i]
			break
		}
	}
	if signinEv == nil || signinEv.Body != signinBody || signinEv.Extra["email"] != "admin@localhost" || signinEv.Extra["password"] != "admin" {
		t.Fatalf("signin event = %+v", signinEv)
	}
}
