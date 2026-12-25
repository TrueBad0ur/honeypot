package servicelog

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"ssh-honeypot/internal/geoip"
	"ssh-honeypot/internal/loot"
)

const (
	maxBodyLog  = 64 << 10
	maxQueryRow = 2000
	maxCollect  = 20000
)

// Event is one recorded interaction with a honeypot service.
type Event struct {
	Time        int64             `json:"time"`
	Service     string            `json:"service"`
	RemoteIP    string            `json:"remote_ip,omitempty"`
	Protocol    string            `json:"protocol,omitempty"`
	Method      string            `json:"method,omitempty"`
	Path        string            `json:"path,omitempty"`
	Status      int               `json:"status,omitempty"`
	ConnID      string            `json:"conn_id,omitempty"`
	Seq         int               `json:"seq,omitempty"`
	DurationMs  int64             `json:"duration_ms,omitempty"`
	ReqBytes    int               `json:"req_bytes,omitempty"`
	RespBytes   int               `json:"resp_bytes,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Country     string            `json:"country,omitempty"`
	ASN         string            `json:"asn,omitempty"`
	ASOrg       string            `json:"as_org,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	Response    string            `json:"response,omitempty"`
	Artifacts   []loot.Artifact   `json:"artifacts,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`
	// Aggregated display fields (set only by Query with Aggregate=true).
	Count     int   `json:"count,omitempty"`
	FirstSeen int64 `json:"first_seen,omitempty"`
	LastSeen  int64 `json:"last_seen,omitempty"`
}

type Log struct {
	dir       string
	mu        sync.Mutex
	archiveMu sync.Mutex
	geo       *geoip.DB

	statsMu    sync.Mutex
	statsCache map[statsCacheKey]*statsCacheEntry
}

func Open(dir string) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	return &Log{dir: dir}, nil
}

func (l *Log) Dir() string { return l.dir }

// SetGeo enables country/ASN enrichment for newly written events.
func (l *Log) SetGeo(db *geoip.DB) {
	l.mu.Lock()
	l.geo = db
	l.mu.Unlock()
}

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

func dateDir(ts int64) string {
	if ts == 0 {
		ts = time.Now().Unix()
	}
	return time.Unix(ts, 0).UTC().Format("2006-01-02")
}

func (l *Log) path(service string, ts int64) string {
	return filepath.Join(l.dir, dateDir(ts), safeService(service)+".jsonl")
}

// ComputeFingerprint returns a stable short hash used for repeat aggregation.
func ComputeFingerprint(ev Event) string {
	h := sha1.New()
	for _, part := range []string{ev.Service, ev.RemoteIP, ev.Protocol, ev.Method, ev.Path, ev.Body} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ArchiveOldLogs compresses completed UTC day directories into
// <logs>/archive/<date>.tar.gz, then removes the unpacked day directory.
// Existing archives are never overwritten. The current day and the files/
// directory are left untouched.
func (l *Log) ArchiveOldLogs() error {
	l.archiveMu.Lock()
	defer l.archiveMu.Unlock()

	entries, err := os.ReadDir(l.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	today := time.Now().UTC().Format("2006-01-02")
	archiveDir := filepath.Join(l.dir, "archive")
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !isDateName(name) || name >= today {
			continue
		}
		final := filepath.Join(archiveDir, name+".tar.gz")
		if _, err := os.Lstat(final); err == nil {
			continue
		}
		if err := os.MkdirAll(archiveDir, 0o700); err != nil {
			return err
		}
		src := filepath.Join(l.dir, name)
		staged := filepath.Join(l.dir, "."+name+".archiving")
		if _, err := os.Lstat(staged); err == nil {
			continue
		}
		l.mu.Lock()
		err := os.Rename(src, staged)
		l.mu.Unlock()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if err := writeDayArchive(final, staged, name); err != nil {
			l.mu.Lock()
			if _, statErr := os.Lstat(src); os.IsNotExist(statErr) {
				_ = os.Rename(staged, src)
			}
			l.mu.Unlock()
			return err
		}
		if err := os.RemoveAll(staged); err != nil {
			return err
		}
	}
	return nil
}

func writeDayArchive(final, staged, day string) error {
	archiveDir := filepath.Dir(final)
	tmp, err := os.CreateTemp(archiveDir, ".archive-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(tmp, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	walkErr := filepath.WalkDir(staged, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(staged, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := filepath.ToSlash(filepath.Join(day, rel))
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = name
		if d.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if d.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if walkErr != nil {
		return walkErr
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpPath, final); err != nil {
		if os.IsExist(err) {
			return nil
		}
		return err
	}
	_ = os.Remove(tmpPath)
	cleanup = false
	return nil
}

// ArchiveLoop archives completed log days immediately and then on every tick
// until ctx is cancelled.
func (l *Log) ArchiveLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	run := func() {
		if err := l.ArchiveOldLogs(); err != nil {
			log.Printf("Log archive error: %v", err)
		}
	}
	run()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// Write appends an event to its daily per-service JSONL file. Completed days
// are archived to logs/archive/<date>.tar.gz by ArchiveLoop.
func (l *Log) Write(ev Event) error {
	if ev.Service == "" {
		return fmt.Errorf("empty service")
	}
	if ev.Time == 0 {
		ev.Time = time.Now().Unix()
	}
	if len(ev.Body) > maxBodyLog {
		ev.Body = ev.Body[:maxBodyLog] + "...[truncated]"
	}
	if ev.Fingerprint == "" {
		ev.Fingerprint = ComputeFingerprint(ev)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.geo != nil && ev.RemoteIP != "" && ev.Country == "" && ev.ASN == "" {
		cc, asn, org := l.geo.Lookup(ev.RemoteIP)
		ev.Country, ev.ASN, ev.ASOrg = cc, asn, org
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	p := l.path(ev.Service, ev.Time)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(line)
	return err
}

type Filter struct {
	Service      string // "" or "all" means all services
	From         int64  // unix seconds, inclusive; 0 = no lower bound
	To           int64  // unix seconds, inclusive; 0 = no upper bound
	IP           string
	Q            string
	Country      string
	UserAgent    string
	Method       string
	ArtifactType string
	Extra        string
	Status       int
	Limit        int
	Offset       int
	Aggregate    bool
}

var services = []string{
	"ssh", "ollama", "docker", "jenkins", "kubernetes",
	"etcd", "comfyui", "jupyter", "litellm", "astra", "game", "rdp", "memcached", "telnet", "canary", "viewer",
}

// Services returns the known service names for UI filters.
func Services() []string { return append([]string(nil), services...) }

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
	if f.Country != "" && !strings.EqualFold(ev.Country, f.Country) {
		return false
	}
	if f.Status != 0 && ev.Status != f.Status {
		return false
	}
	if f.Method != "" && !strings.EqualFold(ev.Method, f.Method) {
		if !strings.Contains(strings.ToLower(ev.Method), strings.ToLower(f.Method)) {
			return false
		}
	}
	if f.UserAgent != "" {
		ua := ev.Headers["User-Agent"]
		if !strings.Contains(strings.ToLower(ua), strings.ToLower(f.UserAgent)) {
			return false
		}
	}
	if f.ArtifactType != "" {
		found := false
		for _, a := range ev.Artifacts {
			if strings.EqualFold(a.Type, f.ArtifactType) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.Extra != "" {
		needle := strings.ToLower(f.Extra)
		hay := ""
		for k, v := range ev.Extra {
			hay += " " + k + "=" + v
		}
		if !strings.Contains(strings.ToLower(hay), needle) {
			return false
		}
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		var b strings.Builder
		b.WriteString(ev.Method + " " + ev.Path + " " + ev.Body + " " + ev.Response + " " + ev.RemoteIP + " " + ev.Service + " " + ev.Country + " " + ev.ASN + " " + ev.ASOrg)
		for k, v := range ev.Headers {
			b.WriteString(" " + k + ":" + v)
		}
		for _, a := range ev.Artifacts {
			b.WriteString(" " + a.Type + ":" + a.Value)
		}
		for k, v := range ev.Extra {
			b.WriteString(" " + k + "=" + v)
		}
		if !strings.Contains(strings.ToLower(b.String()), q) {
			return false
		}
	}
	return true
}

func isDateName(name string) bool {
	if len(name) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", name)
	return err == nil
}

// dateDirs returns matching day directories newest first.
func (l *Log) dateDirs(fromDate, toDate string) ([]string, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || !isDateName(e.Name()) {
			continue
		}
		name := e.Name()
		if fromDate != "" && name < fromDate {
			continue
		}
		if toDate != "" && name > toDate {
			continue
		}
		dirs = append(dirs, name)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	return dirs, nil
}

func (l *Log) dayFiles(day string, service string) []string {
	dir := filepath.Join(l.dir, day)
	if service != "" {
		p := filepath.Join(dir, service+".jsonl")
		if _, err := os.Stat(p); err == nil {
			return []string{p}
		}
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	return files
}

func scanFile(path string, fn func(Event) bool) error {
	fh, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 2<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if !fn(ev) {
			return nil
		}
	}
	return sc.Err()
}

// scanFileReverse reads a JSONL file from the end, invoking fn newest-line first.
// Returning false from fn stops the scan early.
func scanFileReverse(path string, fn func(Event) bool) error {
	fh, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	if size == 0 {
		return nil
	}
	const chunkSize = 64 << 10
	var buf []byte
	offset := size
	stopped := false
	handle := func(line []byte) bool {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			return true
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return true
		}
		if !fn(ev) {
			stopped = true
			return false
		}
		return true
	}
	for offset > 0 && !stopped {
		n := int64(chunkSize)
		if n > offset {
			n = offset
		}
		offset -= n
		chunk := make([]byte, n)
		if _, err := fh.ReadAt(chunk, offset); err != nil {
			return err
		}
		if len(buf) > 0 {
			buf = append(chunk, buf...)
		} else {
			buf = chunk
		}
		for !stopped {
			idx := bytes.LastIndexByte(buf, '\n')
			if idx < 0 {
				break
			}
			line := buf[idx+1:]
			buf = buf[:idx]
			if !handle(line) {
				break
			}
		}
	}
	if !stopped && len(buf) > 0 {
		handle(buf)
	}
	return nil
}

func (l *Log) selectedService(f Filter) string {
	if f.Service == "" || f.Service == "all" {
		return ""
	}
	return safeService(f.Service)
}

func dateBounds(f Filter) (string, string) {
	fromDate, toDate := "", ""
	if f.From > 0 {
		fromDate = time.Unix(f.From, 0).UTC().Format("2006-01-02")
	}
	if f.To > 0 {
		toDate = time.Unix(f.To, 0).UTC().Format("2006-01-02")
	}
	return fromDate, toDate
}

// Query scans daily service logs (newest day first) and returns matching events
// sorted newest-first. Supports offset pagination and repeat aggregation.
func (l *Log) Query(f Filter) ([]Event, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 500
	}
	if limit > maxQueryRow {
		limit = maxQueryRow
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	if offset > maxCollect {
		offset = maxCollect
	}
	keep := limit + offset
	if keep > maxCollect {
		keep = maxCollect
	}
	rawNeed := keep
	if f.Aggregate {
		rawNeed = keep * 5
		if rawNeed > maxCollect {
			rawNeed = maxCollect
		}
	}

	svc := l.selectedService(f)
	fromDate, toDate := dateBounds(f)
	days, err := l.dateDirs(fromDate, toDate)
	if err != nil {
		return nil, err
	}
	var result []Event
	for _, day := range days {
		files := l.dayFiles(day, svc)
		dayEvents := make([]Event, 0, rawNeed)
		for _, path := range files {
			count := 0
			_ = scanFileReverse(path, func(ev Event) bool {
				if f.matches(ev) {
					dayEvents = append(dayEvents, ev)
					count++
					if count >= rawNeed {
						return false
					}
				}
				return true
			})
		}
		result = append(result, dayEvents...)
		sort.SliceStable(result, func(i, j int) bool { return result[i].Time > result[j].Time })
		if len(result) > rawNeed {
			result = result[:rawNeed]
		}
		if len(result) >= rawNeed {
			break
		}
	}
	if len(result) == 0 {
		return nil, nil
	}

	if f.Aggregate {
		seen := make(map[string]int, len(result))
		agg := make([]Event, 0, len(result))
		for _, ev := range result {
			fp := ev.Fingerprint
			if fp == "" {
				fp = ComputeFingerprint(ev)
				ev.Fingerprint = fp
			}
			if idx, ok := seen[fp]; ok {
				agg[idx].Count++
				if ev.Time < agg[idx].FirstSeen {
					agg[idx].FirstSeen = ev.Time
				}
				if ev.Time > agg[idx].LastSeen {
					agg[idx].LastSeen = ev.Time
				}
				continue
			}
			ev.Count = 1
			ev.FirstSeen = ev.Time
			ev.LastSeen = ev.Time
			seen[fp] = len(agg)
			agg = append(agg, ev)
		}
		result = agg
	}
	if offset >= len(result) {
		return nil, nil
	}
	result = result[offset:]
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

// Stream scans every matching event in chronological date order without limit.
// It is intended for exports and offline processing.
func (l *Log) Stream(f Filter, fn func(Event) error) error {
	f.Limit, f.Offset, f.Aggregate = 0, 0, false
	svc := l.selectedService(f)
	fromDate, toDate := dateBounds(f)
	days, err := l.dateDirs(fromDate, toDate)
	if err != nil {
		return err
	}
	var fnErr error
	for i := len(days) - 1; i >= 0; i-- {
		for _, path := range l.dayFiles(days[i], svc) {
			if err := scanFile(path, func(ev Event) bool {
				if !f.matches(ev) {
					return true
				}
				if err := fn(ev); err != nil {
					fnErr = err
					return false
				}
				return true
			}); err != nil {
				return err
			}
			if fnErr != nil {
				return fnErr
			}
		}
	}
	return nil
}

// SessionEvents returns all events for one SSH session/connection ordered chronologically.
func (l *Log) SessionEvents(service, sessionID, connID string, around int64) ([]Event, error) {
	svc := ""
	if service != "" && service != "all" {
		svc = safeService(service)
	}
	fromDate, toDate := "", ""
	if around > 0 {
		fromDate = time.Unix(around-7200, 0).UTC().Format("2006-01-02")
		toDate = time.Unix(around+3600, 0).UTC().Format("2006-01-02")
	}
	days, err := l.dateDirs(fromDate, toDate)
	if err != nil {
		return nil, err
	}
	var result []Event
	found := false
	var newestMatch int64
	stopped := false
	for _, day := range days {
		if stopped {
			break
		}
		for _, path := range l.dayFiles(day, svc) {
			if err := scanFileReverse(path, func(ev Event) bool {
				if found && ev.Time < newestMatch-3600 {
					stopped = true
					return false
				}
				if (sessionID != "" && ev.Extra["session_id"] == sessionID) ||
					(connID != "" && ev.ConnID == connID) {
					result = append(result, ev)
					if !found {
						found = true
						newestMatch = ev.Time
					}
				}
				return true
			}); err != nil {
				return nil, err
			}
			if stopped {
				break
			}
		}
	}
	// Reverse scan returns the newest line first; reverse it back so events
	// sharing the same Unix second keep their original log order.
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Time < result[j].Time })
	return result, nil
}

// statsLightEvent captures only the fields needed for unfiltered/basic stats.
type statsLightEvent struct {
	Time      int64  `json:"time"`
	Service   string `json:"service"`
	RemoteIP  string `json:"remote_ip"`
	Country   string `json:"country"`
	Status    int    `json:"status"`
	Method    string `json:"method"`
	Artifacts []struct {
		Type string `json:"type"`
	} `json:"artifacts"`
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func skipJSONString(b []byte, i int) (int, bool) {
	if i >= len(b) || b[i] != '"' {
		return i, false
	}
	i++
	for i < len(b) {
		if b[i] == '\\' {
			i += 2
			continue
		}
		if b[i] == '"' {
			return i + 1, true
		}
		i++
	}
	return i, false
}

func skipJSONValue(b []byte, i int) (int, bool) {
	if i >= len(b) {
		return i, false
	}
	switch b[i] {
	case '"':
		return skipJSONString(b, i)
	case '{', '[':
		depth := 0
		for i < len(b) {
			switch b[i] {
			case '"':
				next, ok := skipJSONString(b, i)
				if !ok {
					return i, false
				}
				i = next
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, true
				}
			}
			i++
		}
		return i, false
	default:
		for i < len(b) {
			switch b[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i, true
			}
			i++
		}
		return i, true
	}
}

func decodeJSONStringBytes(raw []byte) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	if bytes.IndexByte(inner, '\\') < 0 {
		return string(inner), true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func parseJSONInt(b []byte) (int64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// parseStatsLightLine extracts only the fields needed by stats without
// decoding large path/body/response strings. It returns ok=false on any
// unexpected shape so callers can fall back to encoding/json.
func parseStatsLightLine(line []byte) (statsLightEvent, bool) {
	var ev statsLightEvent
	i := skipJSONSpace(line, 0)
	if i >= len(line) || line[i] != '{' {
		return ev, false
	}
	i++
	for {
		i = skipJSONSpace(line, i)
		if i >= len(line) {
			return ev, false
		}
		if line[i] == '}' {
			return ev, true
		}
		if line[i] == ',' {
			i = skipJSONSpace(line, i+1)
			if i >= len(line) {
				return ev, false
			}
		}
		if line[i] != '"' {
			return ev, false
		}
		keyEnd, ok := skipJSONString(line, i)
		if !ok {
			return ev, false
		}
		keyRaw := line[i+1 : keyEnd-1]
		if bytes.IndexByte(keyRaw, '\\') >= 0 {
			return ev, false
		}
		key := string(keyRaw)
		i = skipJSONSpace(line, keyEnd)
		if i >= len(line) || line[i] != ':' {
			return ev, false
		}
		i = skipJSONSpace(line, i+1)
		if i >= len(line) {
			return ev, false
		}
		switch key {
		case "time", "status":
			start := i
			end, ok := skipJSONValue(line, i)
			if !ok {
				return ev, false
			}
			n, ok := parseJSONInt(line[start:end])
			if !ok {
				return ev, false
			}
			if key == "time" {
				ev.Time = n
			} else {
				ev.Status = int(n)
			}
			i = end
		case "service", "remote_ip", "country", "method":
			if line[i] != '"' {
				return ev, false
			}
			end, ok := skipJSONString(line, i)
			if !ok {
				return ev, false
			}
			val, ok := decodeJSONStringBytes(line[i:end])
			if !ok {
				return ev, false
			}
			switch key {
			case "service":
				ev.Service = val
			case "remote_ip":
				ev.RemoteIP = val
			case "country":
				ev.Country = val
			case "method":
				ev.Method = val
			}
			i = end
		case "artifacts":
			end, ok := skipJSONValue(line, i)
			if !ok {
				return ev, false
			}
			if line[i] == '[' && end > i+2 {
				if err := json.Unmarshal(line[i:end], &ev.Artifacts); err != nil {
					return ev, false
				}
			}
			i = end
		default:
			end, ok := skipJSONValue(line, i)
			if !ok {
				return ev, false
			}
			i = end
		}
		i = skipJSONSpace(line, i)
		if i >= len(line) {
			return ev, false
		}
		if line[i] == ',' {
			i++
			continue
		}
		if line[i] == '}' {
			return ev, true
		}
		return ev, false
	}
}

// scanFileStatsLightFrom reads complete JSONL lines starting at offset and
// returns the offset just past the last complete line consumed.
func scanFileStatsLightFrom(path string, offset int64, fn func(statsLightEvent) bool) (int64, error) {
	fh, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return offset, nil
		}
		return offset, err
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return offset, err
	}
	if offset < 0 || offset > fi.Size() {
		offset = 0
	}
	if offset > 0 {
		if _, err := fh.Seek(offset, io.SeekStart); err != nil {
			return offset, err
		}
	}
	rd := bufio.NewReaderSize(io.LimitReader(fh, fi.Size()-offset), 128<<10)
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 128<<10), 4<<20)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		return 0, nil, nil
	})
	consumed := offset
	for sc.Scan() {
		token := sc.Bytes()
		consumed += int64(len(token) + 1)
		line := bytes.TrimRight(token, "\r")
		if len(line) == 0 {
			continue
		}
		ev, ok := parseStatsLightLine(line)
		if !ok {
			ev = statsLightEvent{}
			ok = json.Unmarshal(line, &ev) == nil
		}
		if ok && !fn(ev) {
			return consumed, nil
		}
	}
	if err := sc.Err(); err != nil {
		return consumed, err
	}
	return consumed, nil
}

func (f Filter) matchesStatsLight(ev statsLightEvent) bool {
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
	if f.Country != "" && !strings.EqualFold(ev.Country, f.Country) {
		return false
	}
	if f.Status != 0 && ev.Status != f.Status {
		return false
	}
	if f.Method != "" && !strings.EqualFold(ev.Method, f.Method) &&
		!strings.Contains(strings.ToLower(ev.Method), strings.ToLower(f.Method)) {
		return false
	}
	if f.ArtifactType != "" {
		found := false
		for _, a := range ev.Artifacts {
			if strings.EqualFold(a.Type, f.ArtifactType) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Stats aggregates counts across all matching events.
type StatsResult struct {
	Total         int            `json:"total"`
	ByService     map[string]int `json:"by_service"`
	ByDay         map[string]int `json:"by_day"`
	ByCountry     map[string]int `json:"by_country"`
	ArtifactTypes map[string]int `json:"artifact_types"`
	TopIPs        []IPCount      `json:"top_ips"`
}

type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

type statsCacheKey struct {
	Service      string
	From         int64
	To           int64
	IP           string
	Country      string
	Method       string
	ArtifactType string
	Status       int
}

type statsCacheEntry struct {
	used          time.Time
	total         int
	byService     map[string]int
	byDay         map[string]int
	byCountry     map[string]int
	artifactTypes map[string]int
	ipCounts      map[string]int
	offsets       map[string]int64
}

func newStatsCacheEntry() *statsCacheEntry {
	return &statsCacheEntry{
		used:          time.Now(),
		byService:     map[string]int{},
		byDay:         map[string]int{},
		byCountry:     map[string]int{},
		artifactTypes: map[string]int{},
		ipCounts:      map[string]int{},
		offsets:       map[string]int64{},
	}
}

func (e *statsCacheEntry) reset() {
	e.used = time.Now()
	e.total = 0
	e.byService = map[string]int{}
	e.byDay = map[string]int{}
	e.byCountry = map[string]int{}
	e.artifactTypes = map[string]int{}
	e.ipCounts = map[string]int{}
	e.offsets = map[string]int64{}
}

func (e *statsCacheEntry) add(ev statsLightEvent) {
	e.total++
	e.byService[ev.Service]++
	e.byDay[dateDir(ev.Time)]++
	if ev.Country != "" {
		e.byCountry[ev.Country]++
	}
	if ev.RemoteIP != "" {
		e.ipCounts[ev.RemoteIP]++
	}
	for _, a := range ev.Artifacts {
		e.artifactTypes[a.Type]++
	}
}

func cloneIntMap(src map[string]int) map[string]int {
	out := make(map[string]int, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func (l *Log) statsLight(f Filter, days []string, svc string) (*StatsResult, error) {
	svcKey := f.Service
	if svcKey == "" || svcKey == "all" {
		svcKey = ""
	}
	key := statsCacheKey{
		Service:      svcKey,
		From:         f.From,
		To:           f.To,
		IP:           f.IP,
		Country:      f.Country,
		Method:       f.Method,
		ArtifactType: f.ArtifactType,
		Status:       f.Status,
	}
	l.statsMu.Lock()
	defer l.statsMu.Unlock()
	if l.statsCache == nil {
		l.statsCache = map[statsCacheKey]*statsCacheEntry{}
	}
	entry := l.statsCache[key]
	if entry == nil {
		if len(l.statsCache) >= 16 {
			var oldKey statsCacheKey
			var oldTime time.Time
			for k, e := range l.statsCache {
				if oldTime.IsZero() || e.used.Before(oldTime) {
					oldKey, oldTime = k, e.used
				}
			}
			delete(l.statsCache, oldKey)
		}
		entry = newStatsCacheEntry()
		l.statsCache[key] = entry
	}
	entry.used = time.Now()

	// If a log file was truncated or replaced, rebuild the aggregate.
	for _, day := range days {
		for _, path := range l.dayFiles(day, svc) {
			fi, err := os.Stat(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, err
			}
			if fi.Size() < entry.offsets[path] {
				entry.reset()
				break
			}
		}
	}
	for _, day := range days {
		for _, path := range l.dayFiles(day, svc) {
			fi, err := os.Stat(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, err
			}
			off := entry.offsets[path]
			if fi.Size() <= off {
				continue
			}
			newOff, err := scanFileStatsLightFrom(path, off, func(ev statsLightEvent) bool {
				if f.matchesStatsLight(ev) {
					entry.add(ev)
				}
				return true
			})
			if err != nil {
				return nil, err
			}
			entry.offsets[path] = newOff
		}
	}

	res := &StatsResult{
		Total:         entry.total,
		ByService:     cloneIntMap(entry.byService),
		ByDay:         cloneIntMap(entry.byDay),
		ByCountry:     cloneIntMap(entry.byCountry),
		ArtifactTypes: cloneIntMap(entry.artifactTypes),
	}
	for ip, c := range entry.ipCounts {
		res.TopIPs = append(res.TopIPs, IPCount{IP: ip, Count: c})
	}
	sort.Slice(res.TopIPs, func(i, j int) bool {
		if res.TopIPs[i].Count != res.TopIPs[j].Count {
			return res.TopIPs[i].Count > res.TopIPs[j].Count
		}
		return res.TopIPs[i].IP < res.TopIPs[j].IP
	})
	if len(res.TopIPs) > 20 {
		res.TopIPs = res.TopIPs[:20]
	}
	return res, nil
}

func (l *Log) Stats(f Filter) (*StatsResult, error) {
	f.Limit, f.Offset, f.Aggregate = 0, 0, false
	svc := l.selectedService(f)
	fromDate, toDate := dateBounds(f)
	days, err := l.dateDirs(fromDate, toDate)
	if err != nil {
		return nil, err
	}
	if f.UserAgent == "" && f.Extra == "" && f.Q == "" {
		return l.statsLight(f, days, svc)
	}

	res := &StatsResult{
		ByService:     map[string]int{},
		ByDay:         map[string]int{},
		ByCountry:     map[string]int{},
		ArtifactTypes: map[string]int{},
	}
	ipCounts := map[string]int{}
	for _, day := range days {
		for _, path := range l.dayFiles(day, svc) {
			if err := scanFile(path, func(ev Event) bool {
				if !f.matches(ev) {
					return true
				}
				res.Total++
				res.ByService[ev.Service]++
				res.ByDay[dateDir(ev.Time)]++
				if ev.Country != "" {
					res.ByCountry[ev.Country]++
				}
				if ev.RemoteIP != "" {
					ipCounts[ev.RemoteIP]++
				}
				for _, a := range ev.Artifacts {
					res.ArtifactTypes[a.Type]++
				}
				return true
			}); err != nil {
				return nil, err
			}
		}
	}
	for ip, c := range ipCounts {
		res.TopIPs = append(res.TopIPs, IPCount{IP: ip, Count: c})
	}
	sort.Slice(res.TopIPs, func(i, j int) bool {
		if res.TopIPs[i].Count != res.TopIPs[j].Count {
			return res.TopIPs[i].Count > res.TopIPs[j].Count
		}
		return res.TopIPs[i].IP < res.TopIPs[j].IP
	})
	if len(res.TopIPs) > 20 {
		res.TopIPs = res.TopIPs[:20]
	}
	return res, nil
}

// IPSummary is a cross-service dossier for one attacker IP.
type IPSummary struct {
	IP        string          `json:"ip"`
	Country   string          `json:"country,omitempty"`
	ASN       string          `json:"asn,omitempty"`
	ASOrg     string          `json:"as_org,omitempty"`
	FirstSeen int64           `json:"first_seen"`
	LastSeen  int64           `json:"last_seen"`
	Total     int             `json:"total"`
	ByService map[string]int  `json:"by_service"`
	Usernames map[string]int  `json:"usernames,omitempty"`
	Artifacts []loot.Artifact `json:"artifacts,omitempty"`
	Recent    []Event         `json:"recent,omitempty"`
}

func (l *Log) IPSummary(ip string) (*IPSummary, error) {
	sum := &IPSummary{IP: ip, ByService: map[string]int{}, Usernames: map[string]int{}}
	artSeen := map[string]bool{}
	svc := ""
	days, err := l.dateDirs("", "")
	if err != nil {
		return nil, err
	}
	for _, day := range days {
		for _, path := range l.dayFiles(day, svc) {
			if err := scanFile(path, func(ev Event) bool {
				if ev.RemoteIP != ip {
					return true
				}
				sum.Total++
				if sum.FirstSeen == 0 || ev.Time < sum.FirstSeen {
					sum.FirstSeen = ev.Time
				}
				if ev.Time > sum.LastSeen {
					sum.LastSeen = ev.Time
				}
				sum.ByService[ev.Service]++
				if sum.Country == "" && ev.Country != "" {
					sum.Country, sum.ASN, sum.ASOrg = ev.Country, ev.ASN, ev.ASOrg
				}
				if u := ev.Extra["username"]; u != "" {
					sum.Usernames[u]++
				} else if ev.Service == "ssh" && (ev.Method == "password" || ev.Method == "publickey" || ev.Method == "keyboard-interactive") && ev.Path != "" {
					sum.Usernames[ev.Path]++
				}
				for _, a := range ev.Artifacts {
					key := a.Type + "\x00" + a.Value
					if !artSeen[key] && len(sum.Artifacts) < 200 {
						artSeen[key] = true
						sum.Artifacts = append(sum.Artifacts, a)
					}
				}
				sum.Recent = append(sum.Recent, ev)
				if len(sum.Recent) > 200 {
					sort.SliceStable(sum.Recent, func(i, j int) bool { return sum.Recent[i].Time > sum.Recent[j].Time })
					sum.Recent = sum.Recent[:100]
				}
				return true
			}); err != nil {
				return nil, err
			}
		}
	}
	sort.SliceStable(sum.Recent, func(i, j int) bool { return sum.Recent[i].Time > sum.Recent[j].Time })
	if len(sum.Recent) > 100 {
		sum.Recent = sum.Recent[:100]
	}
	return sum, nil
}
