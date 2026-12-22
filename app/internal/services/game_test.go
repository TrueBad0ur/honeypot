package services

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

func TestGameCaptchaRecordingAndGate(t *testing.T) {
	log, dir := testLog(t)
	h := GameHandler(log)

	rec := request(t, h, "GET", "/", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "GAME CAPTCHA") || !strings.Contains(rec.Body.String(), "/game.js") {
		t.Fatalf("game page: %d %s", rec.Code, rec.Body.String())
	}
	marker := `window.GAME_SESSION_ID="`
	i := strings.Index(rec.Body.String(), marker)
	if i < 0 {
		t.Fatal("game session id missing from page")
	}
	rest := rec.Body.String()[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j <= 0 {
		t.Fatal("game session id malformed")
	}
	sessionID := rest[:j]

	rec = request(t, h, "GET", "/game.js", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "MediaRecorder") || !strings.Contains(rec.Body.String(), "/api/game/record") {
		t.Fatalf("game js: %d", rec.Code)
	}

	rec = request(t, h, "GET", "/console", "")
	if rec.Code != 302 || rec.Header().Get("Location") != "/?gate=required" {
		t.Fatalf("console gate: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("session_id", sessionID)
	_ = mw.WriteField("result", "win")
	_ = mw.WriteField("score_player", "5")
	_ = mw.WriteField("score_ai", "2")
	_ = mw.WriteField("duration_ms", "12345")
	_ = mw.WriteField("events", `[{"t":0,"type":"start"},{"t":12000,"type":"end","result":"win"}]`)
	fw, err := mw.CreateFormFile("video", "gameplay.webm")
	if err != nil {
		t.Fatal(err)
	}
	videoPayload := []byte("fake-webm-gameplay-video")
	_, _ = fw.Write(videoPayload)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	uploadReq := httptest.NewRequest("POST", "/api/game/record", &buf)
	uploadReq.RemoteAddr = "203.0.113.9:5555"
	uploadReq.Header.Set("Content-Type", mw.FormDataContentType())
	uploadReq.Header.Set("User-Agent", "game-agent/1.0")
	uploadRec := httptest.NewRecorder()
	h.ServeHTTP(uploadRec, uploadReq)
	if uploadRec.Code != 200 || !strings.Contains(uploadRec.Body.String(), `"access":true`) {
		t.Fatalf("record upload: %d %s", uploadRec.Code, uploadRec.Body.String())
	}
	var passCookie *http.Cookie
	for _, c := range uploadRec.Result().Cookies() {
		if c.Name == "game_pass" {
			passCookie = c
		}
	}
	if passCookie == nil || passCookie.Value == "" {
		t.Fatal("game_pass cookie missing after win")
	}

	ipDir := filepath.Join(dir, "files", "203.0.113.9")
	entries, err := os.ReadDir(ipDir)
	if err != nil {
		t.Fatal(err)
	}
	var videoFile, eventsFile, manifestFile string
	for _, e := range entries {
		switch {
		case strings.HasSuffix(e.Name(), ".webm"):
			videoFile = e.Name()
		case strings.HasSuffix(e.Name(), ".json"):
			eventsFile = e.Name()
		case e.Name() == "_gameplay.jsonl":
			manifestFile = e.Name()
		}
	}
	if videoFile == "" || eventsFile == "" || manifestFile == "" {
		t.Fatalf("saved files incomplete in %s: %v", ipDir, entries)
	}
	gotVideo, err := os.ReadFile(filepath.Join(ipDir, videoFile))
	if err != nil || !bytes.Equal(gotVideo, videoPayload) {
		t.Fatalf("saved video mismatch: %v %q", err, gotVideo)
	}
	gotEvents, err := os.ReadFile(filepath.Join(ipDir, eventsFile))
	if err != nil || !strings.Contains(string(gotEvents), sessionID) || !strings.Contains(string(gotEvents), `"result": "win"`) {
		t.Fatalf("saved events mismatch: %v %s", err, gotEvents)
	}
	gotManifest, err := os.ReadFile(filepath.Join(ipDir, manifestFile))
	if err != nil || !strings.Contains(string(gotManifest), videoFile) {
		t.Fatalf("saved manifest mismatch: %v %s", err, gotManifest)
	}

	req := httptest.NewRequest("GET", "/console", nil)
	req.AddCookie(passCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Internal Ops Console") || !strings.Contains(rec.Body.String(), canary.DockerToken) {
		t.Fatalf("console with cookie: %d %s", rec.Code, rec.Body.String())
	}

	evs := readEvents(t, dir, "game")
	var recordEv *servicelog.Event
	for i := range evs {
		if evs[i].Method == "POST" && evs[i].Path == "/api/game/record" {
			recordEv = &evs[i]
			break
		}
	}
	if recordEv == nil {
		t.Fatal("game record event not logged")
	}
	if recordEv.Extra["result"] != "win" || recordEv.Extra["score_player"] != "5" || recordEv.Extra["video_file"] != videoFile || recordEv.Extra["events_file"] != eventsFile {
		t.Fatalf("record event extra = %+v", recordEv.Extra)
	}
	if recordEv.Extra["video_path"] == "" || recordEv.Extra["has_video"] != "true" {
		t.Fatalf("record event video metadata = %+v", recordEv.Extra)
	}
}
