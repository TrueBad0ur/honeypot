package viewer

import (
	"net/http"
	"sort"
	"strconv"
	"time"

	"ssh-honeypot/internal/servicelog"
)

type gameSessionSummary struct {
	SessionID   string `json:"session_id"`
	RemoteIP    string `json:"remote_ip"`
	Country     string `json:"country"`
	Result      string `json:"result"`
	Status      string `json:"status"`
	DurationMs  int64  `json:"duration_ms"`
	ScorePlayer int    `json:"score_player"`
	ScoreAI     int    `json:"score_ai"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
	HasVideo    bool   `json:"has_video"`
	VideoFile   string `json:"video_file,omitempty"`
	VideoPath   string `json:"video_path,omitempty"`
	EventsFile  string `json:"events_file,omitempty"`
}

func (s *Server) handleGame(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	from := time.Now().Add(-7 * 24 * time.Hour).Unix()
	sessions := map[string]*gameSessionSummary{}
	err := s.cfg.Log.Stream(servicelog.Filter{Service: "game", From: from}, func(ev servicelog.Event) error {
		if ev.Method != http.MethodPost || (ev.Path != "/api/game/partial" && ev.Path != "/api/game/record") {
			return nil
		}
		sid := ev.Extra["game_session"]
		if sid == "" {
			sid = ev.RemoteIP
		}
		if sid == "" {
			return nil
		}
		item, ok := sessions[sid]
		if !ok {
			item = &gameSessionSummary{SessionID: sid, RemoteIP: ev.RemoteIP, Country: ev.Country, FirstSeen: ev.Time}
			sessions[sid] = item
		}
		if ev.Time > item.LastSeen {
			item.LastSeen = ev.Time
		}
		if ev.Time < item.FirstSeen || item.FirstSeen == 0 {
			item.FirstSeen = ev.Time
		}
		if ev.RemoteIP != "" {
			item.RemoteIP = ev.RemoteIP
		}
		if ev.Country != "" {
			item.Country = ev.Country
		}
		if v, err := strconv.ParseInt(ev.Extra["duration_ms"], 10, 64); err == nil && v > item.DurationMs {
			item.DurationMs = v
		}
		if v, err := strconv.Atoi(ev.Extra["score_player"]); err == nil {
			item.ScorePlayer = v
		}
		if v, err := strconv.Atoi(ev.Extra["score_ai"]); err == nil {
			item.ScoreAI = v
		}
		if ev.Extra["result"] != "" {
			item.Result = ev.Extra["result"]
		}
		if ev.Extra["video_file"] != "" {
			item.VideoFile = ev.Extra["video_file"]
		}
		if ev.Extra["video_path"] != "" {
			item.VideoPath = ev.Extra["video_path"]
		}
		if ev.Extra["events_file"] != "" {
			item.EventsFile = ev.Extra["events_file"]
		}
		if ev.Extra["has_video"] == "true" {
			item.HasVideo = true
		}
		return nil
	})
	if err != nil {
		http.Error(w, "failed to read game sessions", http.StatusInternalServerError)
		return
	}
	now := time.Now().Unix()
	out := make([]gameSessionSummary, 0, len(sessions))
	for _, item := range sessions {
		switch {
		case item.Result == "win" || item.Result == "loss":
			item.Status = item.Result
		case now-item.LastSeen < 15:
			item.Status = "playing"
		default:
			item.Status = "stopped"
		}
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen == out[j].LastSeen {
			return out[i].DurationMs > out[j].DurationMs
		}
		return out[i].LastSeen > out[j].LastSeen
	})
	if len(out) > 100 {
		out = out[:100]
	}
	writeJSON(w, struct {
		Sessions []gameSessionSummary `json:"sessions"`
	}{Sessions: out})
}
