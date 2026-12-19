package viewer

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-honeypot/internal/servicelog"
)

func TestViewerAuthAndLogs(t *testing.T) {
	logDir := t.TempDir()
	log, err := servicelog.Open(logDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []servicelog.Event{
		{Time: 1000, Service: "ollama", RemoteIP: "1.2.3.4", Method: "GET", Path: "/api/tags"},
		{Time: 2000, Service: "docker", RemoteIP: "5.6.7.8", Method: "POST", Path: "/containers/create", Body: "http://evil.example/x"},
		{Time: 3000, Service: "ssh", RemoteIP: "1.2.3.4", Method: "password", Path: "root", Body: "toor"},
	} {
		if err := log.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	certDir := t.TempDir()
	srv, err := New(Config{
		Host: "127.0.0.1", Port: 8443, User: "admin", Password: "secret",
		CertDir: certDir, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(certDir, "viewer.crt")); err != nil {
		t.Fatalf("viewer cert not generated: %v", err)
	}
	handler := srv.http.Handler

	// no credentials -> 401
	req := httptest.NewRequest("GET", "/api/logs", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth = %d", rec.Code)
	}

	get := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", target, nil)
		req.SetBasicAuth("admin", "secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec = get("/")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Honeypot logs") {
		t.Fatalf("index = %d", rec.Code)
	}

	rec = get("/api/logs?service=docker")
	if rec.Code != 200 {
		t.Fatalf("logs status = %d", rec.Code)
	}
	var payload struct {
		Events []servicelog.Event `json:"events"`
		Count  int                `json:"count"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Count != 1 || payload.Events[0].Service != "docker" {
		t.Fatalf("payload = %+v", payload)
	}

	rec = get("/api/logs?ip=1.2.3.4&from=1500&to=3500")
	body, _ := io.ReadAll(rec.Body)
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Count != 1 || payload.Events[0].Time != 3000 {
		t.Fatalf("filtered = %s", body)
	}

	rec = get("/api/logs?q=evil.example")
	_ = json.NewDecoder(rec.Body).Decode(&payload)
	if payload.Count != 1 || payload.Events[0].Service != "docker" {
		t.Fatalf("search = %+v", payload)
	}

	rec = get("/api/logs?service=nope")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad service = %d", rec.Code)
	}
}
