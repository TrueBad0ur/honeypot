package viewer

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/servicelog"
)

func newTestHandler(t *testing.T, log *servicelog.Log) http.Handler {
	t.Helper()
	srv, err := New(Config{
		Host: "127.0.0.1", Port: 8443, User: "admin", Password: "secret",
		CertDir: t.TempDir(), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.http.Handler
}

func authedGet(handler http.Handler, target, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	req.SetBasicAuth("admin", "secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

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
		return authedGet(handler, target, "")
	}

	rec = get("/")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Honeypot logs") {
		t.Fatalf("index = %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("index security headers = %v", rec.Header())
	}
	mapRec := get("/worldmap.js")
	if mapRec.Code != 200 || !strings.Contains(mapRec.Header().Get("Content-Type"), "javascript") || !strings.Contains(mapRec.Body.String(), `"US"`) {
		t.Fatalf("world map script = %d %q %s", mapRec.Code, mapRec.Header().Get("Content-Type"), mapRec.Body.String()[:80])
	}
	if !strings.Contains(rec.Body.String(), `src="/worldmap.js"`) || !strings.Contains(rec.Body.String(), `id="chart-map"`) || !strings.Contains(rec.Body.String(), `id="canary-panel"`) || !strings.Contains(rec.Body.String(), `openCanaryTarget`) || !strings.Contains(rec.Body.String(), `canary-hit-open`) {
		t.Fatalf("index missing world map or canary wiring")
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

func TestParseTimeParam(t *testing.T) {
	want := time.Date(2021, 1, 15, 10, 30, 0, 0, time.UTC).Unix()
	cases := []struct {
		in          string
		dateOnlyEnd bool
		want        int64
		wantErr     bool
	}{
		{in: "", want: 0},
		{in: "1600000000", want: 1600000000},
		{in: "2021-01-15T10:30:00Z", want: want},
		{in: "2021-01-15T10:30:00+02:00", want: want - 2*3600},
		{in: "2021-01-15T10:30", want: want},
		{in: "2021-01-15", want: time.Date(2021, 1, 15, 0, 0, 0, 0, time.UTC).Unix()},
		{in: "2021-01-15", dateOnlyEnd: true, want: time.Date(2021, 1, 15, 23, 59, 59, 0, time.UTC).Unix()},
		{in: "not-a-time", wantErr: true},
	}
	for _, tc := range cases {
		got, err := parseTimeParam(tc.in, tc.dateOnlyEnd)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseTimeParam(%q) expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTimeParam(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseTimeParam(%q, %v) = %d, want %d", tc.in, tc.dateOnlyEnd, got, tc.want)
		}
	}
}

func TestViewerFiltersStatsIPExportMeta(t *testing.T) {
	logDir := t.TempDir()
	log, err := servicelog.Open(logDir)
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2021, 1, 15, 10, 0, 0, 0, time.UTC).Unix()
	t2 := time.Date(2021, 1, 16, 1, 0, 0, 0, time.UTC).Unix()
	t3 := time.Date(2021, 1, 16, 23, 30, 0, 0, time.UTC).Unix()

	dockerEvent := servicelog.Event{
		Time: t1, Service: "docker", RemoteIP: "10.0.0.1", Protocol: "http",
		Method: "POST", Path: "/containers", Status: 201, DurationMs: 42,
		ConnID: "c1", Seq: 2, ReqBytes: 100, RespBytes: 200,
		Country: "US", ASN: "AS123", ASOrg: "Org",
		Headers:   map[string]string{"User-Agent": "curl/8", "X-Test": "yes"},
		Body:      "payload repeat",
		Response:  "created",
		Artifacts: []loot.Artifact{{Type: "url", Value: "http://evil.example/a", Context: "ctx"}},
		Extra:     map[string]string{"env": "prod", "username": "root"},
	}
	repeat := dockerEvent
	repeat.Time = t2
	sshEvent := servicelog.Event{
		Time: t3, Service: "ssh", RemoteIP: "10.0.0.2", Protocol: "ssh",
		Method: "password", Path: "admin", Body: "x",
		Country: "DE", ASN: "AS456", ASOrg: "OtherOrg",
		Artifacts: []loot.Artifact{{Type: "key", Value: "ssh-rsa AAA"}},
		Extra:     map[string]string{"username": "admin"},
	}
	for _, ev := range []servicelog.Event{dockerEvent, repeat, sshEvent} {
		if err := log.Write(ev); err != nil {
			t.Fatal(err)
		}
	}

	// Daily per-service log layout.
	dockerFile := filepath.Join(logDir, "2021-01-15", "docker.jsonl")
	data, err := os.ReadFile(dockerFile)
	if err != nil {
		t.Fatalf("daily docker log: %v", err)
	}
	if strings.Count(string(data), "\n") != 1 {
		t.Fatalf("daily docker log lines = %d", strings.Count(string(data), "\n"))
	}
	if _, err := os.Stat(filepath.Join(logDir, "2021-01-16", "ssh.jsonl")); err != nil {
		t.Fatalf("daily ssh log: %v", err)
	}

	handler := newTestHandler(t, log)
	get := func(target string) *httptest.ResponseRecorder {
		return authedGet(handler, target, "198.51.100.1:1234")
	}
	decodeLogs := func(rec *httptest.ResponseRecorder) ([]servicelog.Event, int) {
		t.Helper()
		if rec.Code != 200 {
			t.Fatalf("logs status = %d body=%s", rec.Code, rec.Body.String())
		}
		var payload struct {
			Events []servicelog.Event `json:"events"`
			Count  int                `json:"count"`
		}
		if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		return payload.Events, payload.Count
	}

	// /api/meta
	rec := get("/api/meta")
	if rec.Code != 200 {
		t.Fatalf("meta = %d", rec.Code)
	}
	var meta struct {
		Services []string `json:"services"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&meta); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(meta.Services, servicelog.Services()) {
		t.Fatalf("meta services = %v", meta.Services)
	}

	base := "from=2021-01-01&to=2021-01-17"
	filterCases := []struct {
		name   string
		query  string
		count  int
		checks func(t *testing.T, events []servicelog.Event)
	}{
		{name: "service", query: "service=docker&" + base, count: 2},
		{name: "country", query: "country=us&" + base, count: 2},
		{name: "ua", query: "ua=curl/8&" + base, count: 2},
		{name: "method", query: "method=post&" + base, count: 2},
		{name: "status", query: "status=201&" + base, count: 2},
		{name: "artifact", query: "artifact=url&" + base, count: 2},
		{name: "extra", query: "extra=env=prod&" + base, count: 2},
		{name: "ip", query: "ip=10.0.0.2&" + base, count: 1, checks: func(t *testing.T, events []servicelog.Event) {
			if events[0].Service != "ssh" {
				t.Fatalf("ip filter got %+v", events[0])
			}
		}},
		{name: "q", query: "q=payload+repeat&" + base, count: 2},
		{name: "date-only-end-of-day", query: "service=ssh&from=2021-01-16&to=2021-01-16", count: 1},
		{name: "datetime-local", query: "service=docker&from=2021-01-15T11:00&to=2021-01-16T02:00", count: 1, checks: func(t *testing.T, events []servicelog.Event) {
			if events[0].Time != t2 {
				t.Fatalf("datetime filter got %+v", events[0])
			}
		}},
		{name: "rfc3339", query: "service=docker&from=2021-01-16T00:00:00Z&to=2021-01-16T02:00:00Z", count: 1},
		{name: "pagination-first", query: "service=docker&limit=1&" + base, count: 1, checks: func(t *testing.T, events []servicelog.Event) {
			if events[0].Time != t2 {
				t.Fatalf("expected newest event, got %+v", events[0])
			}
		}},
		{name: "pagination-offset", query: "service=docker&limit=1&offset=1&" + base, count: 1, checks: func(t *testing.T, events []servicelog.Event) {
			if events[0].Time != t1 {
				t.Fatalf("expected second event, got %+v", events[0])
			}
		}},
		{name: "pagination-past-end", query: "service=docker&limit=10&offset=5&" + base, count: 0},
	}
	for _, tc := range filterCases {
		t.Run(tc.name, func(t *testing.T) {
			events, count := decodeLogs(get("/api/logs?" + tc.query))
			if count != tc.count || len(events) != tc.count {
				t.Fatalf("count=%d len=%d want %d", count, len(events), tc.count)
			}
			if tc.checks != nil {
				tc.checks(t, events)
			}
		})
	}

	// Aggregate repeats.
	for _, agg := range []string{"1", "true"} {
		events, count := decodeLogs(get("/api/logs?service=docker&aggregate=" + agg + "&" + base))
		if count != 1 || len(events) != 1 {
			t.Fatalf("aggregate=%s count=%d events=%+v", agg, count, events)
		}
		ev := events[0]
		if ev.Count != 2 || ev.FirstSeen != t1 || ev.LastSeen != t2 || ev.Fingerprint == "" {
			t.Fatalf("aggregate=%s event = %+v", agg, ev)
		}
	}

	// Invalid parameters.
	if rec := get("/api/logs?service=nope"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad service = %d", rec.Code)
	}
	if rec := get("/api/logs?from=not-a-time"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad from = %d", rec.Code)
	}
	if rec := get("/api/logs?status=abc"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad status = %d", rec.Code)
	}
	if rec := get("/api/logs?service=viewer&" + base); rec.Code != 200 {
		t.Fatalf("viewer service filter = %d", rec.Code)
	}

	// /api/stats ignores limit/offset/aggregate.
	rec = get("/api/stats?service=docker&limit=1&offset=5&aggregate=1&" + base)
	if rec.Code != 200 {
		t.Fatalf("stats = %d", rec.Code)
	}
	var stats servicelog.StatsResult
	if err := json.NewDecoder(rec.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	if stats.Total != 2 || stats.ByService["docker"] != 2 || stats.ByCountry["US"] != 2 ||
		stats.ByDay["2021-01-15"] != 1 || stats.ByDay["2021-01-16"] != 1 || stats.ArtifactTypes["url"] != 2 {
		t.Fatalf("stats = %+v", stats)
	}
	if len(stats.TopIPs) != 1 || stats.TopIPs[0].IP != "10.0.0.1" || stats.TopIPs[0].Count != 2 {
		t.Fatalf("stats top ips = %+v", stats.TopIPs)
	}
	// All services within the fixed date range.
	rec = get("/api/stats?" + base)
	if rec.Code != 200 {
		t.Fatalf("stats all = %d", rec.Code)
	}
	var allStats servicelog.StatsResult
	if err := json.NewDecoder(rec.Body).Decode(&allStats); err != nil {
		t.Fatal(err)
	}
	if allStats.Total != 3 || allStats.ByService["docker"] != 2 || allStats.ByService["ssh"] != 1 {
		t.Fatalf("all stats = %+v", allStats)
	}

	// /api/ip
	rec = get("/api/ip?ip=10.0.0.1")
	if rec.Code != 200 {
		t.Fatalf("ip dossier = %d", rec.Code)
	}
	var summary servicelog.IPSummary
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.IP != "10.0.0.1" || summary.Total != 2 || summary.Country != "US" ||
		summary.ASN != "AS123" || summary.ASOrg != "Org" ||
		summary.FirstSeen != t1 || summary.LastSeen != t2 ||
		summary.ByService["docker"] != 2 || summary.Usernames["root"] != 2 ||
		len(summary.Artifacts) != 1 || summary.Artifacts[0].Value != "http://evil.example/a" ||
		len(summary.Recent) != 2 {
		t.Fatalf("summary = %+v", summary)
	}
	rec = get("/api/ip?ip=203.0.113.9")
	if rec.Code != 200 {
		t.Fatalf("unknown ip = %d", rec.Code)
	}
	summary = servicelog.IPSummary{}
	if err := json.NewDecoder(rec.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.IP != "203.0.113.9" || summary.Total != 0 {
		t.Fatalf("unknown summary = %+v", summary)
	}
	if rec := get("/api/ip"); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty ip = %d", rec.Code)
	}

	// /api/export JSON streams all matching events regardless of limit.
	rec = get("/api/export?format=json&service=docker&limit=1&" + base)
	if rec.Code != 200 {
		t.Fatalf("export json = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("export json content-type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("export json disposition = %q", cd)
	}
	var exported []servicelog.Event
	if err := json.NewDecoder(rec.Body).Decode(&exported); err != nil {
		t.Fatal(err)
	}
	if len(exported) != 2 || exported[0].Time != t1 || exported[1].Time != t2 {
		t.Fatalf("exported = %+v", exported)
	}

	// /api/export CSV.
	rec = get("/api/export?format=csv&service=docker&" + base)
	if rec.Code != 200 {
		t.Fatalf("export csv = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("export csv content-type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("export csv disposition = %q", cd)
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	wantHeader := []string{"time", "service", "remote_ip", "country", "asn", "as_org", "protocol", "method", "path", "status", "duration_ms", "conn_id", "seq", "req_bytes", "resp_bytes", "fingerprint", "headers", "body", "response", "artifacts", "extra"}
	if len(rows) != 3 || !reflect.DeepEqual(rows[0], wantHeader) {
		t.Fatalf("csv rows = %+v", rows)
	}
	row := rows[1]
	if row[0] != strconv.FormatInt(t1, 10) || row[1] != "docker" || row[2] != "10.0.0.1" || row[3] != "US" ||
		row[4] != "AS123" || row[5] != "Org" || row[6] != "http" || row[7] != "POST" ||
		row[8] != "/containers" || row[9] != "201" || row[10] != "42" || row[11] != "c1" ||
		row[12] != "2" || row[13] != "100" || row[14] != "200" || row[15] == "" ||
		row[17] != "payload repeat" || row[18] != "created" {
		t.Fatalf("csv row = %+v", row)
	}
	var headers map[string]string
	if err := json.Unmarshal([]byte(row[16]), &headers); err != nil || headers["User-Agent"] != "curl/8" {
		t.Fatalf("csv headers = %q err=%v", row[16], err)
	}
	var artifacts []loot.Artifact
	if err := json.Unmarshal([]byte(row[19]), &artifacts); err != nil || len(artifacts) != 1 || artifacts[0].Type != "url" {
		t.Fatalf("csv artifacts = %q err=%v", row[19], err)
	}
	var extra map[string]string
	if err := json.Unmarshal([]byte(row[20]), &extra); err != nil || extra["env"] != "prod" {
		t.Fatalf("csv extra = %q err=%v", row[20], err)
	}
	if rec := get("/api/export?format=xml"); rec.Code != http.StatusBadRequest {
		t.Fatalf("export bad format = %d", rec.Code)
	}
}

func TestViewerSystemDisk(t *testing.T) {
	logDir := t.TempDir()
	log, err := servicelog.Open(logDir)
	if err != nil {
		t.Fatal(err)
	}
	handler := newTestHandler(t, log)
	rec := authedGet(handler, "/api/system", "203.0.113.8:4444")
	if rec.Code != http.StatusOK {
		t.Fatalf("system status = %d body=%s", rec.Code, rec.Body.String())
	}
	var info diskInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("system json: %v body=%s", err, rec.Body.String())
	}
	if info.Path != logDir || info.Size == "" || info.Avail == "" || info.TotalBytes == 0 || info.UsePercent < 0 || info.UsePercent > 100 {
		t.Fatalf("disk info = %+v", info)
	}
}

func TestViewerAuthEventLogging(t *testing.T) {
	logDir := t.TempDir()
	log, err := servicelog.Open(logDir)
	if err != nil {
		t.Fatal(err)
	}
	handler := newTestHandler(t, log)

	// Two failed attempts from the same IP are both logged (no auth rate limiting).
	req := httptest.NewRequest("GET", "/api/logs", nil)
	req.RemoteAddr = "203.0.113.7:5555"
	req.SetBasicAuth("hacker", "wrong")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("failed auth = %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/other", nil)
	req.RemoteAddr = "203.0.113.7:5556"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("second failed auth = %d", rec.Code)
	}

	failed, err := log.Query(servicelog.Filter{Service: "viewer", Method: "auth-failed"})
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 2 {
		t.Fatalf("auth-failed events = %+v", failed)
	}
	seenPath := map[string]servicelog.Event{}
	for _, ev := range failed {
		seenPath[ev.Path] = ev
		if ev.Service != "viewer" || ev.RemoteIP != "203.0.113.7" || ev.Protocol != "https" ||
			ev.Status != http.StatusUnauthorized || ev.Time == 0 {
			t.Fatalf("auth-failed event = %+v", ev)
		}
	}
	if got := seenPath["/api/logs"].Extra["username"]; got != "hacker" {
		t.Fatalf("failed username = %q", got)
	}
	if got := seenPath["/other"].Extra["username"]; got != "" {
		t.Fatalf("missing username = %q", got)
	}

	// Successful auth is logged once per IP per 10 minutes.
	ok := func(target, remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", target, nil)
		req.RemoteAddr = remoteAddr
		req.SetBasicAuth("admin", "secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := ok("/api/meta", "198.51.100.2:4444"); rec.Code != 200 {
		t.Fatalf("ok auth = %d", rec.Code)
	}
	if rec := ok("/api/meta", "198.51.100.2:4445"); rec.Code != 200 {
		t.Fatalf("second ok auth = %d", rec.Code)
	}
	success, err := log.Query(servicelog.Filter{Service: "viewer", Method: "auth-success", IP: "198.51.100.2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(success) != 1 {
		t.Fatalf("auth-success events = %+v", success)
	}
	ev := success[0]
	if ev.Service != "viewer" || ev.RemoteIP != "198.51.100.2" || ev.Protocol != "https" ||
		ev.Path != "/api/meta" || ev.Status != 200 || ev.Extra["username"] != "admin" || ev.Time == 0 {
		t.Fatalf("auth-success event = %+v", ev)
	}

	// An authenticated 404 must not be logged as a 401/honeypot event and must not bypass the 10m dedupe.
	before, err := log.Query(servicelog.Filter{Service: "viewer"})
	if err != nil {
		t.Fatal(err)
	}
	if rec := ok("/does-not-exist", "198.51.100.2:4446"); rec.Code != http.StatusNotFound {
		t.Fatalf("404 = %d", rec.Code)
	}
	after, err := log.Query(servicelog.Filter{Service: "viewer"})
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("authenticated 404 added viewer events: before=%d after=%d", len(before), len(after))
	}
	all401, err := log.Query(servicelog.Filter{Service: "viewer", Status: 401})
	if err != nil {
		t.Fatal(err)
	}
	if len(all401) != 2 {
		t.Fatalf("viewer 401 events = %+v", all401)
	}

	// A different IP gets its own auth-success event.
	if rec := ok("/", "198.51.100.3:5555"); rec.Code != 200 {
		t.Fatalf("third ok auth = %d", rec.Code)
	}
	success, err = log.Query(servicelog.Filter{Service: "viewer", Method: "auth-success"})
	if err != nil {
		t.Fatal(err)
	}
	if len(success) != 2 {
		t.Fatalf("auth-success total = %+v", success)
	}
}

func TestViewerSessionEndpoint(t *testing.T) {
	logDir := t.TempDir()
	log, err := servicelog.Open(logDir)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2021, 1, 15, 10, 0, 0, 0, time.UTC).Unix()
	for _, ev := range []servicelog.Event{
		{Time: base, Service: "ssh", RemoteIP: "1.2.3.4", Protocol: "ssh", Method: "handshake", ConnID: "conn1", Path: "ssh", Body: "SSH-2.0-Go"},
		{Time: base + 1, Service: "ssh", RemoteIP: "1.2.3.4", Protocol: "ssh", Method: "password", ConnID: "conn1", Path: "admin", Body: "root@123", Extra: map[string]string{"session_id": "sid1"}},
		{Time: base + 2, Service: "ssh", RemoteIP: "1.2.3.4", Protocol: "ssh", Method: "command", ConnID: "conn1", Path: "uptime", Extra: map[string]string{"session_id": "sid1"}},
		{Time: base + 3, Service: "telnet", RemoteIP: "1.2.3.5", Protocol: "telnet", Method: "password", ConnID: "tel1", Path: "root", Body: "secret", Extra: map[string]string{"session_id": "tel1", "hostname": "box"}},
		{Time: base + 4, Service: "telnet", RemoteIP: "1.2.3.5", Protocol: "telnet", Method: "command", ConnID: "tel1", Path: "id", Extra: map[string]string{"session_id": "tel1", "hostname": "box"}},
	} {
		if err := log.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	handler := newTestHandler(t, log)
	rec := authedGet(handler, "/api/session?sid=sid1&conn=conn1", "")
	if rec.Code != 200 {
		t.Fatalf("session status = %d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Events []servicelog.Event `json:"events"`
		Count  int                `json:"count"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Count != 3 || len(payload.Events) != 3 ||
		payload.Events[0].Method != "handshake" || payload.Events[1].Method != "password" || payload.Events[2].Path != "uptime" {
		t.Fatalf("session payload = %+v", payload)
	}
	if rec := authedGet(handler, "/api/session", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing params = %d", rec.Code)
	}
	rec = authedGet(handler, "/api/session?service=telnet&sid=tel1&around="+strconv.FormatInt(base+4, 10), "")
	if rec.Code != 200 {
		t.Fatalf("telnet session status = %d body=%s", rec.Code, rec.Body.String())
	}
	payload = struct {
		Events []servicelog.Event `json:"events"`
		Count  int                `json:"count"`
	}{}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Count != 2 || len(payload.Events) != 2 ||
		payload.Events[0].Service != "telnet" || payload.Events[0].Method != "password" || payload.Events[1].Path != "id" {
		t.Fatalf("telnet session payload = %+v", payload)
	}
}
