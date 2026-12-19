package servicelog

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"ssh-honeypot/internal/loot"
)

const (
	maxFileSize = 16 << 20 // 16 MB per service log
	maxBackups  = 3
	maxBodyLog  = 64 << 10
)

// Event is one recorded interaction with a honeypot service.
type Event struct {
	Time       int64             `json:"time"`
	Service    string            `json:"service"`
	RemoteIP   string            `json:"remote_ip,omitempty"`
	RemotePort string            `json:"remote_port,omitempty"`
	Protocol   string            `json:"protocol,omitempty"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	Status     int               `json:"status,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Response   string            `json:"response,omitempty"`
	Artifacts  []loot.Artifact   `json:"artifacts,omitempty"`
	Extra      map[string]string `json:"extra,omitempty"`
}

type Log struct {
	dir string
	mu  sync.Mutex
}

func Open(dir string) (*Log, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	return &Log{dir: dir}, nil
}

func (l *Log) Dir() string { return l.dir }

func safeService(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func (l *Log) path(service string) string {
	return filepath.Join(l.dir, safeService(service)+".jsonl")
}

// Write appends an event to the JSONL file of its service, rotating by size.
func (l *Log) Write(ev Event) error {
	if ev.Service == "" {
		return fmt.Errorf("empty service")
	}
	if len(ev.Body) > maxBodyLog {
		ev.Body = ev.Body[:maxBodyLog] + "...[truncated]"
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	base := l.path(ev.Service)
	if fi, err := os.Stat(base); err == nil && fi.Size()+int64(len(line)) > maxFileSize {
		l.rotate(base)
	}
	f, err := os.OpenFile(base, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(line)
	return err
}

func (l *Log) rotate(base string) {
	_ = os.Remove(base + "." + strconv.Itoa(maxBackups))
	for i := maxBackups - 1; i >= 1; i-- {
		_ = os.Rename(base+"."+strconv.Itoa(i), base+"."+strconv.Itoa(i+1))
	}
	_ = os.Rename(base, base+".1")
}

type Filter struct {
	Service string // "" or "all" means all services
	From    int64  // unix seconds, inclusive; 0 = no lower bound
	To      int64  // unix seconds, inclusive; 0 = no upper bound
	IP      string
	Q       string
	Limit   int
}

var services = []string{"ssh", "ollama", "docker", "jenkins", "kubernetes"}

func (f Filter) matches(ev Event) bool {
	svc := f.Service
	if svc == "" || svc == "all" {
		svc = ""
	}
	if svc != "" && ev.Service != svc {
		return false
	}
	if f.From > 0 && ev.Time < f.From {
		return false
	}
	if f.To > 0 && ev.Time > f.To {
		return false
	}
	if f.IP != "" && !strings.Contains(ev.RemoteIP, f.IP) {
		return false
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		hay := strings.ToLower(ev.Method + " " + ev.Path + " " + ev.Body + " " + ev.Response + " " + ev.RemoteIP + " " + ev.Service)
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

// Query scans service log files (newest file first) and returns matching events
// sorted newest-first, capped at Limit (default 500, max 2000).
func (l *Log) Query(f Filter) ([]Event, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}

	selected := services
	if f.Service != "" && f.Service != "all" {
		selected = []string{safeService(f.Service)}
	}
	var result []Event
	for _, svc := range selected {
		base := l.path(svc)
		// newest file first: base, base.1, base.2, base.3
		files := []string{base}
		for i := 1; i <= maxBackups; i++ {
			files = append(files, base+"."+strconv.Itoa(i))
		}
		matchedInService := 0
		for _, path := range files {
			n, err := l.scan(path, f, limit, &result)
			if err != nil {
				return nil, err
			}
			matchedInService += n
			if matchedInService >= limit {
				break
			}
		}
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Time > result[j].Time })
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func (l *Log) scan(path string, f Filter, limit int, result *[]Event) (int, error) {
	fh, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	defer fh.Close()

	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 2<<20)
	matched := 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if !f.matches(ev) {
			continue
		}
		*result = append(*result, ev)
		matched++
		// Bound memory for huge files: keep only the newest matches seen so far.
		if len(*result) > limit && len(*result) > 4*limit {
			sort.SliceStable(*result, func(i, j int) bool { return (*result)[i].Time > (*result)[j].Time })
			*result = (*result)[:limit]
		}
	}
	if err := sc.Err(); err != nil {
		return matched, err
	}
	if len(*result) > limit {
		sort.SliceStable(*result, func(i, j int) bool { return (*result)[i].Time > (*result)[j].Time })
		*result = (*result)[:limit]
	}
	return matched, nil
}
