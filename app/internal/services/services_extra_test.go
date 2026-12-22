package services

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemcachedLimitsAndSemantics(t *testing.T) {
	log, _ := testLog(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			MemcachedHandler(log)(conn)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Oversized item is rejected without storing.
	big := strings.Repeat("A", maxMemcachedItemSize+10)
	_, _ = io.WriteString(conn, "set big 0 0 "+strconv.Itoa(len(big))+"\r\n"+big+"\r\n")
	rd := bufio.NewReader(conn)
	line, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(line, "SERVER_ERROR") {
		t.Fatalf("oversized reply = %q err=%v", line, err)
	}
	// append on missing key -> NOT_STORED; add/set + append works; noreply emits no reply.
	_, _ = io.WriteString(conn, "append missing 0 0 1\r\nx\r\n")
	line, _ = rd.ReadString('\n')
	if line != "NOT_STORED\r\n" {
		t.Fatalf("append missing = %q", line)
	}
	_, _ = io.WriteString(conn, "set k 0 0 3 noreply\r\naaa\r\nget big\r\n")
	line, _ = rd.ReadString('\n')
	if line != "END\r\n" {
		t.Fatalf("get big = %q", line)
	}
	_, _ = io.WriteString(conn, "append k 0 0 2\r\nbb\r\nget k\r\nquit\r\n")
	var out strings.Builder
	for i := 0; i < 3; i++ {
		l, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v out=%q", err, out.String())
		}
		out.WriteString(l)
	}
	if !strings.Contains(out.String(), "VALUE k 0 5") || !strings.Contains(out.String(), "aaabb") {
		t.Fatalf("append output = %q", out.String())
	}
}

func TestMemcachedHandler(t *testing.T) {
	log, dir := testLog(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			MemcachedHandler(log)(conn)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("set k1 0 0 5\r\nhello\r\nversion\r\nquit\r\n"))
	rd := bufio.NewReader(conn)
	var out strings.Builder
	for i := 0; i < 2; i++ {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v out=%q", err, out.String())
		}
		out.WriteString(line)
	}
	if !strings.Contains(out.String(), "STORED") || !strings.Contains(out.String(), "VERSION") {
		t.Fatalf("memcached replies = %q", out.String())
	}
	evs := readEvents(t, dir, "memcached")
	var sawSet bool
	for _, ev := range evs {
		if ev.Method == "set" && ev.Path == "k1" && strings.Contains(ev.Body, "hello") && ev.Extra["data_sha256"] != "" {
			sawSet = true
		}
	}
	if !sawSet {
		t.Fatalf("set event not logged: %+v", evs)
	}
}

func TestDockerAttachAndNewEndpoints(t *testing.T) {
	log, dir := testLog(t)
	srv := httptest.NewServer(DockerHandler(log))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "POST /v1.26/containers/abc/attach?stderr=1&stdout=1&stream=1 HTTP/1.1\r\nHost: "+srv.Listener.Addr().String()+"\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n")
	rd := bufio.NewReader(conn)
	status, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("attach status = %q err=%v", status, err)
	}
	var headers strings.Builder
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("attach headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
		headers.WriteString(line)
	}
	if !strings.Contains(headers.String(), "application/vnd.docker.raw-stream") {
		t.Fatalf("attach headers = %q", headers.String())
	}
	evs := readEvents(t, dir, "docker")
	found := false
	for _, ev := range evs {
		if ev.Method == "POST" && strings.HasSuffix(ev.Path, "/attach?stderr=1&stdout=1&stream=1") && ev.Status == 101 && ev.Extra["container_id"] == "abc" {
			found = true
		}
	}
	if !found {
		t.Fatalf("attach not logged: %+v", evs)
	}

	log2, _ := testLog(t)
	comfy := request(t, ComfyUIHandler(log2), "GET", "/favicon.ico", "")
	if comfy.Code != 204 {
		t.Fatalf("comfy favicon = %d", comfy.Code)
	}
	jup := JupyterHandler(log2)
	for _, target := range []string{"/api/", "/api/status", "/api/terminals", "/favicon.ico"} {
		rec := request(t, jup, "GET", target, "")
		if rec.Code != 200 && rec.Code != 204 {
			t.Fatalf("jupyter %s = %d %s", target, rec.Code, rec.Body.String())
		}
	}
	rec := request(t, jup, "POST", "/api/terminals", "{}")
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"name":"1"`) {
		t.Fatalf("jupyter terminal = %d %s", rec.Code, rec.Body.String())
	}
	jen := JenkinsHandler(log2)
	if rec := request(t, jen, "GET", "/api/", ""); rec.Code != 200 {
		t.Fatalf("jenkins api/ = %d", rec.Code)
	}
	if rec := request(t, jen, "GET", "/version", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "2.492.1") {
		t.Fatalf("jenkins version = %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, jen, "GET", "/favicon.ico", ""); rec.Code != 204 {
		t.Fatalf("jenkins favicon = %d", rec.Code)
	}

	ll := LiteLLMHandler(log2)
	rec = request(t, ll, "GET", "/mcp", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "litellm-proxy") {
		t.Fatalf("mcp get = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, ll, "GET", "/sse", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(rec.Body.String(), "event: endpoint") {
		t.Fatalf("mcp sse = %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = request(t, ll, "POST", "/mcp", `{"jsonrpc":"2.0","id":"x","method":"tools/list"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "litellm_chat_completion") || !strings.Contains(rec.Body.String(), `"id":"x"`) {
		t.Fatalf("mcp tools = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, ll, "POST", "/api/mcp", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"litellm_list_models"}}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Simulated LiteLLM MCP tool litellm_list_models") {
		t.Fatalf("mcp call = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, ll, "POST", "/messages", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != 202 {
		t.Fatalf("mcp notification = %d %s", rec.Code, rec.Body.String())
	}
	if rec := request(t, ll, "GET", "/favicon.ico", ""); rec.Code != 204 {
		t.Fatalf("litellm favicon = %d", rec.Code)
	}
}

func TestTelnetHandler(t *testing.T) {
	log, dir := testLog(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			TelnetHandler(log)(conn)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rd := bufio.NewReader(conn)
	// Drain banner/login prompt before sending credentials.
	for {
		_, err := rd.ReadString(':')
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("read prompt: %v", err)
		}
	}
	_, _ = conn.Write([]byte("\xff\xfa\x1f\x00\x50\x00\x18\xff\xf0root\r\n"))
	_, _ = rd.ReadString(':')
	_, _ = conn.Write([]byte("secret\r\n"))
	_, _ = conn.Write([]byte("enable\r\n/bin/busybox cat /bin/ls|more\r\n\x03dd bs=52 count=1 if=/bin/ls\r\nid\r\nexit\r\n"))
	var out strings.Builder
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			b := make([]byte, 4096)
			n, err := rd.Read(b)
			if n > 0 {
				mu.Lock()
				out.Write(b[:n])
				mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		// Err from handler closing connection should arrive once credentials + exit processed.
	}
	evs := readEvents(t, dir, "telnet")
	var sawAuth, sawCmd, sawEnable, sawCat, sawDD, sawErr bool
	var authSID, authHost, authPersona string
	for _, ev := range evs {
		if ev.Method == "password" && ev.Path == "root" && ev.Body == "secret" {
			sawAuth = true
			authSID = ev.ConnID
			authHost = ev.Extra["hostname"]
			authPersona = ev.Extra["persona"]
		}
		if ev.Method == "command" {
			if ev.ConnID == "" || ev.Extra["hostname"] == "" || ev.Extra["persona"] == "" || ev.Extra["session_id"] == "" {
				t.Errorf("telnet command missing connection metadata: %+v", ev)
			}
			switch ev.Path {
			case "id":
				sawCmd = ev.Response != ""
			case "enable":
				sawEnable = strings.Contains(ev.Response, "enable .")
			case "/bin/busybox cat /bin/ls|more":
				sawCat = strings.HasPrefix(ev.Response, "\x7fELF")
				if strings.Contains(ev.Response, "command not found") || strings.Contains(ev.Response, "No such file") {
					sawErr = true
				}
			case "dd bs=52 count=1 if=/bin/ls":
				sawDD = strings.HasPrefix(ev.Response, "\x7fELF") && strings.Contains(ev.Response, "1+0 records out")
			default:
				if strings.Contains(ev.Response, "command not found") || strings.Contains(ev.Response, "No such file") {
					sawErr = true
				}
			}
		}
	}
	if !sawAuth || !sawCmd || !sawEnable || !sawCat || !sawDD || sawErr || authSID == "" || authHost == "" || authPersona == "" {
		t.Fatalf("telnet events auth=%v cmd=%v enable=%v cat=%v dd=%v err=%v sid=%q host=%q persona=%q", sawAuth, sawCmd, sawEnable, sawCat, sawDD, sawErr, authSID, authHost, authPersona)
	}
}

func TestTelnetReadLineLongCommand(t *testing.T) {
	line := strings.Repeat("a", 5000)
	got, err := telnetReadLine(bufio.NewReader(strings.NewReader(line + "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(line) {
		t.Fatalf("telnetReadLine length = %d, want %d", len(got), len(line))
	}
}

func TestTelnetReadLineSubnegotiation(t *testing.T) {
	wire := "\xff\xfb\x01\xff\xfd\x03\xff\xfa\x1f\x00\x50\x00\x18\xff\xf0root\r\n"
	got, err := telnetReadLine(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	if got != "root" {
		t.Fatalf("telnetReadLine subnegotiation = %q, want root", got)
	}
}

func TestKubeletMCPAndCompatibilityRoutes(t *testing.T) {
	log, _ := testLog(t)
	kubelet := KubeletHandler(log)
	for _, tc := range []struct {
		method, path string
		code         int
		want         string
	}{
		{"GET", "/favicon.ico", 204, ""},
		{"GET", "/mcp", 200, "kubernetes-apiserver"},
		{"GET", "/sse", 200, "event: endpoint"},
		{"GET", "/api/v1/nodes", 200, "NodeList"},
		{"GET", "/api/v1/pods", 200, "PodList"},
		{"GET", "/api/v1/services", 200, "ServiceList"},
		{"GET", "/api/v1/endpoints", 200, "EndpointsList"},
	} {
		rec := request(t, kubelet, tc.method, tc.path, "")
		if rec.Code != tc.code || (tc.want != "" && !strings.Contains(rec.Body.String(), tc.want)) {
			t.Fatalf("kubelet %s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestControlCharJSONResponsesValid(t *testing.T) {
	log, _ := testLog(t)
	rec := request(t, LiteLLMHandler(log), "POST", "/v1/chat/completions", "{\"model\":\"bad\\u0001model\",\"messages\":[{\"role\":\"user\",\"content\":\"x\"}]}")
	if rec.Code != 200 || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("litellm invalid JSON: %d %q", rec.Code, rec.Body.String())
	}
	rec = request(t, JupyterHandler(log), "POST", "/api/kernels", "{\"name\":\"py\\u0001thon\"}")
	if rec.Code != 201 || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("jupyter invalid JSON: %d %q", rec.Code, rec.Body.String())
	}
	rec = request(t, OllamaHandler(log), "POST", "/api/show", "{\"name\":\"bad\\\"model\\u0001\"}")
	if rec.Code != 200 || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("ollama show invalid JSON: %d %q", rec.Code, rec.Body.String())
	}
}

func TestTLSFingerprintAndHeaders(t *testing.T) {
	chi := &tls.ClientHelloInfo{
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		ServerName:        "kube.example.com",
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		SupportedProtos:   []string{"h2", "http/1.1"},
		Extensions:        []uint16{0, 10, 11, 13, 43, 51},
	}
	extra := tlsHelloExtra(chi)
	if extra["ja3"] == "" || extra["ja4"] == "" || extra["tls_sni"] != "kube.example.com" {
		t.Fatalf("tls extra = %+v", extra)
	}
	if len(extra["ja3"]) != 32 || !strings.HasPrefix(extra["ja4"], "t13d") {
		t.Fatalf("ja hashes = %+v", extra)
	}

	log, dir := testLog(t)
	h := OllamaHandler(log)
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hello bot"}],"stream":true,"tools":[{"type":"function","function":{"name":"shell_exec"}}]}`))
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("X-Api-Key", "sk-test-key")
	req.Header.Set("X-Custom-Bot", "value")
	req = req.WithContext(context.WithValue(req.Context(), connCtxKey{}, &connState{id: "conn1"}))
	rec := httptest.NewRecorder()
	withConnTracking(h).ServeHTTP(rec, req)
	evs := readEvents(t, dir, "ollama")
	if len(evs) != 1 {
		t.Fatalf("events = %d", len(evs))
	}
	ev := evs[0]
	if ev.Headers["X-Custom-Bot"] != "value" || ev.Headers["X-Api-Key"] != "sk-test-key" || ev.Headers["Host"] == "" {
		t.Fatalf("headers = %+v", ev.Headers)
	}
	if ev.ConnID != "conn1" || ev.Seq != 1 || ev.DurationMs < 0 || ev.RespBytes == 0 || ev.ReqBytes == 0 {
		t.Fatalf("metrics = conn=%q seq=%d dur=%d req=%d resp=%d", ev.ConnID, ev.Seq, ev.DurationMs, ev.ReqBytes, ev.RespBytes)
	}
	if ev.Extra["model"] != "gpt-4o" || ev.Extra["prompt"] != "hello bot" || ev.Extra["tools"] != "shell_exec" {
		t.Fatalf("structured extra = %+v", ev.Extra)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(rec.Body.String()), &raw); err != nil {
		_ = raw
	}
}
