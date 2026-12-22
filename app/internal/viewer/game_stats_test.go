package viewer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ssh-honeypot/internal/servicelog"
)

func TestGameStatsEndpoint(t *testing.T) {
	log, err := servicelog.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, ev := range []servicelog.Event{
		{Time: now - 10, Service: "game", RemoteIP: "198.51.100.5", Country: "RU", Method: "POST", Path: "/api/game/partial", Extra: map[string]string{"game_session": "sess1", "duration_ms": "4000", "score_player": "1", "score_ai": "0", "result": "in_progress", "video_file": "game_sess1_partial.webm"}},
		{Time: now, Service: "game", RemoteIP: "198.51.100.5", Country: "RU", Method: "POST", Path: "/api/game/record", Extra: map[string]string{"game_session": "sess1", "duration_ms": "12000", "score_player": "5", "score_ai": "2", "result": "win", "video_file": "game_1010_sess1.webm", "has_video": "true"}},
	} {
		if err := log.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	h := newTestHandler(t, log)
	rec := authedGet(h, "/api/game", "")
	if rec.Code != 200 {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Sessions []gameSessionSummary `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Sessions) != 1 {
		t.Fatalf("sessions = %+v", resp.Sessions)
	}
	s := resp.Sessions[0]
	if s.RemoteIP != "198.51.100.5" || s.DurationMs != 12000 || s.ScorePlayer != 5 || s.ScoreAI != 2 || s.Result != "win" || s.Status != "win" || s.VideoFile != "game_1010_sess1.webm" || !s.HasVideo {
		t.Fatalf("session = %+v", s)
	}

	videoDir := filepath.Join(log.Dir(), "files", "198.51.100.5")
	if err := os.MkdirAll(videoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(videoDir, "game_test.webm"), []byte("video-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = authedGet(h, "/api/game/file?ip=198.51.100.5&file=game_test.webm", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "video/webm" || rec.Body.String() != "video-bytes" {
		t.Fatalf("game file: %d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = authedGet(h, "/api/game/file?ip=198.51.100.5&file=../secret.webm", "")
	if rec.Code == 200 {
		t.Fatalf("traversal should be rejected: %d", rec.Code)
	}
}
