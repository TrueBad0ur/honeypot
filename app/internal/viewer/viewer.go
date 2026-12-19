package viewer

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/tlsutil"
)

//go:embed index.html
var indexHTML []byte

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
	s := &Server{cfg: cfg, cert: cert}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/logs", s.handleLogs)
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

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.cfg.User)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.Password)) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="honeypot logs", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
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

func parseTimeParam(v string) int64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.Unix()
	}
	return 0
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	service := q.Get("service")
	if service == "" {
		service = "all"
	}
	switch service {
	case "all", "ssh", "ollama", "docker", "jenkins", "kubernetes":
	default:
		http.Error(w, "unknown service", http.StatusBadRequest)
		return
	}
	limit := 500
	if v := q.Get("limit"); v != "" {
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
	events, err := s.cfg.Log.Query(servicelog.Filter{
		Service: service,
		From:    parseTimeParam(q.Get("from")),
		To:      parseTimeParam(q.Get("to")),
		IP:      strings.TrimSpace(q.Get("ip")),
		Q:       strings.TrimSpace(q.Get("q")),
		Limit:   limit,
	})
	if err != nil {
		http.Error(w, "failed to read logs", http.StatusInternalServerError)
		return
	}
	if events == nil {
		events = []servicelog.Event{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Events []servicelog.Event `json:"events"`
		Count  int                `json:"count"`
	}{Events: events, Count: len(events)})
}
