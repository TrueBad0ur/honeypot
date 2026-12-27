package viewer

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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

type gameFileRecord struct {
	Time        int64  `json:"time"`
	RemoteIP    string `json:"remote_ip"`
	SessionID   string `json:"session_id"`
	Result      string `json:"result"`
	ScorePlayer int    `json:"score_player"`
	ScoreAI     int    `json:"score_ai"`
	DurationMs  int64  `json:"duration_ms"`
	HasVideo    bool   `json:"has_video"`
	VideoFile   string `json:"video_file"`
	EventsFile  string `json:"events_file"`
}

func mergeGameFileRecord(sessions map[string]*gameSessionSummary, rec gameFileRecord, fallbackIP, eventsFile string) {
	sid := strings.TrimSpace(rec.SessionID)
	if sid == "" {
		sid = strings.TrimSpace(rec.RemoteIP)
	}
	if sid == "" {
		sid = fallbackIP
	}
	if sid == "" {
		return
	}
	item, ok := sessions[sid]
	if !ok {
		item = &gameSessionSummary{SessionID: sid}
		sessions[sid] = item
	}
	if rec.RemoteIP != "" {
		item.RemoteIP = rec.RemoteIP
	} else if item.RemoteIP == "" {
		item.RemoteIP = fallbackIP
	}
	if rec.Time > 0 {
		start := rec.Time
		if rec.DurationMs > 0 {
			start -= rec.DurationMs / 1000
		}
		if item.FirstSeen == 0 || start < item.FirstSeen {
			item.FirstSeen = start
		}
		if rec.Time > item.LastSeen {
			item.LastSeen = rec.Time
		}
	}
	if rec.DurationMs > item.DurationMs {
		item.DurationMs = rec.DurationMs
	}
	finalized := item.Result == "win" || item.Result == "loss"
	if rec.Result != "" && !(finalized && (rec.Result == "in_progress" || rec.Result == "unknown")) {
		if rec.Result == "win" || rec.Result == "loss" || !finalized {
			item.Result = rec.Result
			item.ScorePlayer = rec.ScorePlayer
			item.ScoreAI = rec.ScoreAI
		}
	}
	if rec.VideoFile != "" {
		item.VideoFile = rec.VideoFile
		item.HasVideo = true
	} else if rec.HasVideo {
		item.HasVideo = true
	}
	if rec.EventsFile != "" {
		item.EventsFile = rec.EventsFile
	} else if eventsFile != "" && item.EventsFile == "" {
		item.EventsFile = eventsFile
	}
}

func (s *Server) loadGameFiles(sessions map[string]*gameSessionSummary) {
	filesDir := filepath.Join(s.cfg.Log.Dir(), "files")
	ipDirs, err := os.ReadDir(filesDir)
	if err != nil {
		return
	}
	for _, ipDir := range ipDirs {
		if !ipDir.IsDir() {
			continue
		}
		dir := filepath.Join(filesDir, ipDir.Name())
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			switch {
			case name == "_gameplay.jsonl":
				s.loadGameManifest(filepath.Join(dir, name), sessions)
			case strings.HasPrefix(name, "game_") && strings.HasSuffix(name, "_partial.json"):
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					continue
				}
				var rec gameFileRecord
				if err := json.Unmarshal(data, &rec); err != nil {
					continue
				}
				rec.EventsFile = name
				rec.HasVideo = rec.HasVideo || rec.VideoFile != ""
				mergeGameFileRecord(sessions, rec, ipDir.Name(), name)
			}
		}
	}
}

func (s *Server) loadGameManifest(path string, sessions map[string]*gameSessionSummary) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 2<<20)
	for sc.Scan() {
		var rec gameFileRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			continue
		}
		rec.HasVideo = rec.HasVideo || rec.VideoFile != ""
		mergeGameFileRecord(sessions, rec, filepath.Base(filepath.Dir(path)), "")
	}
}

func (s *Server) handleGame(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	from := time.Now().Add(-7 * 24 * time.Hour).Unix()
	sessions := map[string]*gameSessionSummary{}
	s.loadGameFiles(sessions)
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
