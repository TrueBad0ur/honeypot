package viewer

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/tlsutil"
)

//go:embed index.html
var indexHTML []byte

//go:embed worldmap.js
var worldMapJS []byte

type Config struct {
	Host     string
	Port     uint
	User     string
	Password string
	CertDir  string
	Log      *servicelog.Log
}

type Server struct {
	cfg  Config
	http *http.Server
	cert tls.Certificate

	authMu   sync.Mutex
	authSeen map[string]time.Time
}

func New(cfg Config) (*Server, error) {
	if cfg.User == "" || cfg.Password == "" {
		return nil, fmt.Errorf("viewer credentials are required")
	}
	if cfg.Log == nil {
		return nil, fmt.Errorf("viewer log store is required")
	}
	if cfg.Host == "" {
		cfg.Host = "0.0.0.0"
	}
	if cfg.Port == 0 {
		cfg.Port = 8443
	}
	if cfg.CertDir == "" {
		cfg.CertDir = "keys"
	}
	cert, err := tlsutil.LoadOrCreate(cfg.CertDir, "viewer")
	if err != nil {
		return nil, fmt.Errorf("viewer cert: %w", err)
	}
	s := &Server{cfg: cfg, cert: cert, authSeen: map[string]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/worldmap.js", s.handleWorldMap)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/session", s.handleSession)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/ip", s.handleIP)
	mux.HandleFunc("/api/export", s.handleExport)
	mux.HandleFunc("/api/meta", s.handleMeta)
	mux.HandleFunc("/api/system", s.handleSystem)
	mux.HandleFunc("/api/game", s.handleGame)
	mux.HandleFunc("/api/game/file", s.handleGameFile)
	s.http = &http.Server{
		Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))),
		Handler:           s.auth(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	return s, nil
}

func (s *Server) Addr() string { return s.http.Addr }

func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.http.Addr)
	if err != nil {
		return fmt.Errorf("viewer listen %s: %w", s.http.Addr, err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{s.cert},
		MinVersion:   tls.VersionTLS12,
	})
	log.Printf("Started HTTPS viewer on https://%s", s.Addr())
	go func() {
		if err := s.http.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("viewer error: %v", err)
		}
	}()
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.http.Shutdown(ctx)
}

func remoteHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (s *Server) logAuthSuccess(r *http.Request, user string) {
	ip := remoteHost(r.RemoteAddr)
	now := time.Now()
	s.authMu.Lock()
	for k, last := range s.authSeen {
		if now.Sub(last) >= 10*time.Minute {
			delete(s.authSeen, k)
		}
	}
	if last, ok := s.authSeen[ip]; ok && now.Sub(last) < 10*time.Minute {
		s.authMu.Unlock()
		return
	}
	s.authSeen[ip] = now
	s.authMu.Unlock()
	_ = s.cfg.Log.Write(servicelog.Event{
		Time:     now.Unix(),
		Service:  "viewer",
		RemoteIP: ip,
		Protocol: "https",
		Method:   "auth-success",
		Path:     r.URL.Path,
		Status:   http.StatusOK,
		Extra:    map[string]string{"username": user},
	})
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")

		user, pass, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.cfg.User)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.Password)) == 1
		if !ok || !userOK || !passOK {
			_ = s.cfg.Log.Write(servicelog.Event{
				Time:     time.Now().Unix(),
				Service:  "viewer",
				RemoteIP: remoteHost(r.RemoteAddr),
				Protocol: "https",
				Method:   "auth-failed",
				Path:     r.URL.Path,
				Status:   http.StatusUnauthorized,
				Extra:    map[string]string{"username": user},
			})
			w.Header().Set("WWW-Authenticate", `Basic realm="honeypot logs", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.logAuthSuccess(r, user)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleWorldMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(worldMapJS)
}

func parseTimeParam(v string, dateOnlyEnd bool) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.Unix(), nil
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04", v, time.UTC); err == nil {
		return t.Unix(), nil
	}
	if t, err := time.ParseInLocation("2006-01-02", v, time.UTC); err == nil {
		if dateOnlyEnd {
			return t.Add(24*time.Hour - time.Second).Unix(), nil
		}
		return t.Unix(), nil
	}
	return 0, fmt.Errorf("invalid time %q", v)
}

func validService(service string) bool {
	if service == "all" {
		return true
	}
	for _, svc := range servicelog.Services() {
		if svc == service {
			return true
		}
	}
	return false
}

func (s *Server) parseFilter(r *http.Request) (servicelog.Filter, error) {
	q := r.URL.Query()
	var f servicelog.Filter

	service := strings.ToLower(strings.TrimSpace(q.Get("service")))
	if service == "" {
		service = "all"
	}
	if !validService(service) {
		return f, fmt.Errorf("unknown service")
	}
	f.Service = service

	from, err := parseTimeParam(q.Get("from"), false)
	if err != nil {
		return f, fmt.Errorf("invalid from: %w", err)
	}
	to, err := parseTimeParam(q.Get("to"), true)
	if err != nil {
		return f, fmt.Errorf("invalid to: %w", err)
	}
	f.From = from
	f.To = to

	f.IP = strings.TrimSpace(q.Get("ip"))
	f.Q = strings.TrimSpace(q.Get("q"))
	f.Country = strings.TrimSpace(q.Get("country"))
	f.UserAgent = strings.TrimSpace(q.Get("ua"))
	f.Method = strings.TrimSpace(q.Get("method"))
	f.ArtifactType = strings.TrimSpace(q.Get("artifact"))
	f.Extra = strings.TrimSpace(q.Get("extra"))

	if v := strings.TrimSpace(q.Get("status")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return f, fmt.Errorf("invalid status")
		}
		f.Status = n
	}

	limit := 500
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	f.Limit = limit

	if v := strings.TrimSpace(q.Get("offset")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			f.Offset = n
		}
	}
	if f.Offset < 0 {
		f.Offset = 0
	}

	if v := strings.TrimSpace(q.Get("aggregate")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			f.Aggregate = b
		}
	}
	return f, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f, err := s.parseFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	events, err := s.cfg.Log.Query(f)
	if err != nil {
		http.Error(w, "failed to read logs", http.StatusInternalServerError)
		return
	}
	if events == nil {
		events = []servicelog.Event{}
	}
	writeJSON(w, struct {
		Events []servicelog.Event `json:"events"`
		Count  int                `json:"count"`
	}{Events: events, Count: len(events)})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	sid := strings.TrimSpace(q.Get("sid"))
	conn := strings.TrimSpace(q.Get("conn"))
	service := strings.TrimSpace(q.Get("service"))
	if service == "" {
		service = "ssh"
	}
	if sid == "" && conn == "" {
		http.Error(w, "sid or conn is required", http.StatusBadRequest)
		return
	}
	var around int64
	if v := strings.TrimSpace(q.Get("around")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			around = n
		}
	}
	events, err := s.cfg.Log.SessionEvents(service, sid, conn, around)
	if err != nil {
		http.Error(w, "failed to read session events", http.StatusInternalServerError)
		return
	}
	if events == nil {
		events = []servicelog.Event{}
	}
	writeJSON(w, struct {
		Events []servicelog.Event `json:"events"`
		Count  int                `json:"count"`
	}{Events: events, Count: len(events)})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f, err := s.parseFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.Limit, f.Offset, f.Aggregate = 0, 0, false
	stats, err := s.cfg.Log.Stats(f)
	if err != nil {
		http.Error(w, "failed to read stats", http.StatusInternalServerError)
		return
	}
	writeJSON(w, stats)
}

func (s *Server) handleIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		http.Error(w, "ip is required", http.StatusBadRequest)
		return
	}
	summary, err := s.cfg.Log.IPSummary(ip)
	if err != nil {
		http.Error(w, "failed to read ip summary", http.StatusInternalServerError)
		return
	}
	writeJSON(w, summary)
}

type diskInfo struct {
	Path       string  `json:"path"`
	Size       string  `json:"size"`
	Used       string  `json:"used"`
	Avail      string  `json:"avail"`
	UsePercent float64 `json:"use_percent"`
	TotalBytes uint64  `json:"total_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	AvailBytes uint64  `json:"avail_bytes"`
}

func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatUint(n, 10) + "B"
	}
	units := []string{"K", "M", "G", "T", "P"}
	v := float64(n)
	i := -1
	for v >= unit && i < len(units)-1 {
		v /= unit
		i++
	}
	if v >= 10 {
		return strconv.FormatFloat(v, 'f', 0, 64) + units[i]
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + units[i]
}

func (s *Server) diskInfo() (diskInfo, error) {
	path := s.cfg.Log.Dir()
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return diskInfo{}, err
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bfree * bsize
	avail := st.Bavail * bsize
	if free > total {
		free = total
	}
	used := total - free
	denom := used + avail
	percent := 0.0
	if denom > 0 {
		percent = float64(used) / float64(denom) * 100
	}
	percent = float64(int(percent*10+0.5)) / 10
	return diskInfo{
		Path:       path,
		Size:       humanBytes(total),
		Used:       humanBytes(used),
		Avail:      humanBytes(avail),
		UsePercent: percent,
		TotalBytes: total,
		UsedBytes:  used,
		AvailBytes: avail,
	}, nil
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	info, err := s.diskInfo()
	if err != nil {
		http.Error(w, "failed to read disk usage", http.StatusInternalServerError)
		return
	}
	writeJSON(w, info)
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, struct {
		Services []string `json:"services"`
	}{Services: servicelog.Services()})
}

var exportCSVHeader = []string{
	"time", "service", "remote_ip", "country", "asn", "as_org", "protocol", "method", "path",
	"status", "duration_ms", "conn_id", "seq", "req_bytes", "resp_bytes", "fingerprint",
	"headers", "body", "response", "artifacts", "extra",
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		http.Error(w, "unsupported format", http.StatusBadRequest)
		return
	}
	f, err := s.parseFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.Limit, f.Offset, f.Aggregate = 0, 0, false

	switch format {
	case "json":
		exportJSON(w, r, s.cfg.Log, f)
	case "csv":
		exportCSV(w, r, s.cfg.Log, f)
	}
}

func exportJSON(w http.ResponseWriter, r *http.Request, logStore *servicelog.Log, f servicelog.Filter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="honeypot-logs.json"`)
	w.Header().Set("Cache-Control", "no-store")

	flusher, _ := w.(http.Flusher)
	if _, err := w.Write([]byte("[")); err != nil {
		return
	}
	first := true
	streamErr := logStore.Stream(f, func(ev servicelog.Event) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if !first {
			if _, err := w.Write([]byte(",")); err != nil {
				return err
			}
		}
		first = false
		if _, err := w.Write(b); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	})
	if streamErr != nil {
		log.Printf("viewer export json: %v", streamErr)
	}
	_, _ = w.Write([]byte("]"))
	if flusher != nil {
		flusher.Flush()
	}
}

func exportCSV(w http.ResponseWriter, r *http.Request, logStore *servicelog.Log, f servicelog.Filter) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="honeypot-logs.csv"`)
	w.Header().Set("Cache-Control", "no-store")

	cw := csv.NewWriter(w)
	if err := cw.Write(exportCSVHeader); err != nil {
		return
	}
	streamErr := logStore.Stream(f, func(ev servicelog.Event) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		headers, err := json.Marshal(ev.Headers)
		if err != nil {
			return err
		}
		artifacts, err := json.Marshal(ev.Artifacts)
		if err != nil {
			return err
		}
		extra, err := json.Marshal(ev.Extra)
		if err != nil {
			return err
		}
		status := strconv.Itoa(ev.Status)
		seq := strconv.Itoa(ev.Seq)
		duration := strconv.FormatInt(ev.DurationMs, 10)
		reqBytes := strconv.Itoa(ev.ReqBytes)
		respBytes := strconv.Itoa(ev.RespBytes)
		return cw.Write([]string{
			strconv.FormatInt(ev.Time, 10),
			ev.Service,
			ev.RemoteIP,
			ev.Country,
			ev.ASN,
			ev.ASOrg,
			ev.Protocol,
			ev.Method,
			ev.Path,
			status,
			duration,
			ev.ConnID,
			seq,
			reqBytes,
			respBytes,
			ev.Fingerprint,
			string(headers),
			ev.Body,
			ev.Response,
			string(artifacts),
			string(extra),
		})
	})
	if streamErr != nil {
		log.Printf("viewer export csv: %v", streamErr)
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		log.Printf("viewer export csv flush: %v", err)
	}
}
