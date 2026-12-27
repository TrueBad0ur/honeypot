package payloads

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	maxPayloadBytes = 32 << 20
	previewBytes    = 64 << 10
	maxConcurrent   = 4
	successCacheTTL = 10 * time.Minute
	failureCacheTTL = 90 * time.Second
	acquireTimeout  = 12 * time.Second
	requestTimeout  = 12 * time.Second
)

type Result struct {
	Path     string
	Filename string
	SHA256   string
	Size     int64
	Content  []byte
	Cached   bool
}

type cacheEntry struct {
	time       time.Time
	res        Result
	sourcePath string
	err        error
}

type Store struct {
	baseDir      string
	allowPrivate bool
	client       *http.Client
	sem          chan struct{}
	mu           sync.Mutex
	cache        map[string]cacheEntry
	manifestMu   sync.Mutex
	captureOnce  sync.Once
	captureQueue chan captureJob
}

type captureJob struct {
	remoteIP      string
	rawURL        string
	suggestedName string
	source        string
}

var (
	storesMu sync.Mutex
	stores   = map[string]*Store{}
)

// ForDir returns the shared payload store rooted at <logsDir>/files.
func ForDir(logsDir string) *Store {
	if logsDir == "" {
		logsDir = "logs"
	}
	key := filepath.Clean(logsDir)
	storesMu.Lock()
	defer storesMu.Unlock()
	if s, ok := stores[key]; ok {
		return s
	}
	s := newStore(filepath.Join(key, "files"), false)
	stores[key] = s
	return s
}

func cleanupTempFiles(baseDir string) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(baseDir, e.Name())
		names, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, n := range names {
			if strings.HasPrefix(n.Name(), ".download-") || strings.HasPrefix(n.Name(), ".copy-") || strings.HasPrefix(n.Name(), ".upload-") {
				_ = os.Remove(filepath.Join(dir, n.Name()))
			}
		}
	}
}

func newStore(baseDir string, allowPrivate bool) *Store {
	_ = os.MkdirAll(baseDir, 0o700)
	cleanupTempFiles(baseDir)
	s := &Store{
		baseDir:      baseDir,
		allowPrivate: allowPrivate,
		sem:          make(chan struct{}, maxConcurrent),
		cache:        map[string]cacheEntry{},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           s.dialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
	}
	s.client = &http.Client{
		Timeout:   requestTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("unsupported redirect scheme")
			}
			return nil
		},
	}
	return s
}

func (s *Store) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IPAddr
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IPAddr{{IP: ip}}
	} else {
		ips, err = net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var lastErr error
	for _, ipAddr := range ips {
		if !s.allowPrivate && isBlockedIP(ipAddr.IP) {
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("blocked address")
	}
	return nil, lastErr
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] == 10, v4[0] == 127, v4[0] >= 224:
			return true
		case v4[0] == 169 && v4[1] == 254:
			return true
		case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
			return true
		case v4[0] == 192 && v4[1] == 168:
			return true
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127:
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0:
			return true
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19):
			return true
		case v4[0] == 198 && v4[1] == 51 && v4[2] == 100:
			return true
		case v4[0] == 203 && v4[1] == 0 && v4[2] == 113:
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast()
}

func sanitizeIP(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	remote = strings.TrimSpace(remote)
	if ip := net.ParseIP(remote); ip != nil {
		return ip.String()
	}
	if remote == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range remote {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == ':' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func sanitizeFilename(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	name = strings.TrimLeft(name, ".")
	if name == "" || name == "." || name == "/" {
		return "download.bin"
	}
	var b strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	rs := []rune(out)
	if len(rs) > 100 {
		out = string(rs[:100])
	}
	if out == "" {
		return "download.bin"
	}
	return out
}

func urlBase(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err == nil {
		if base := path.Base(strings.Trim(parsed.Path, "/")); base != "" && base != "." && base != "/" {
			return base
		}
	}
	return "download.bin"
}

func (s *Store) lookupCache(key string, now time.Time) (Result, string, error, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.cache[key]
	if !ok {
		return Result{}, "", nil, false
	}
	ttl := successCacheTTL
	if entry.err != nil {
		ttl = failureCacheTTL
	}
	if now.Sub(entry.time) >= ttl {
		delete(s.cache, key)
		return Result{}, "", nil, false
	}
	if entry.err != nil {
		return Result{}, "", entry.err, true
	}
	if _, err := os.Stat(entry.sourcePath); err != nil {
		delete(s.cache, key)
		return Result{}, "", nil, false
	}
	return entry.res, entry.sourcePath, nil, true
}

func (s *Store) putCache(key string, entry cacheEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) > 1024 {
		for k, v := range s.cache {
			if time.Since(v.time) > successCacheTTL {
				delete(s.cache, k)
			}
		}
	}
	if len(s.cache) > 2048 {
		s.cache = map[string]cacheEntry{}
	}
	s.cache[key] = entry
}

func (s *Store) Fetch(remoteIP, rawURL, suggestedName, source string) (Result, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" || len(rawURL) > 4096 {
		return Result{}, errors.New("invalid url")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return Result{}, errors.New("unsupported url")
	}
	parsed.Fragment = ""
	parsed.RawFragment = ""
	key := parsed.String()
	now := time.Now()
	if res, sourcePath, cachedErr, ok := s.lookupCache(key, now); ok {
		if cachedErr != nil {
			return Result{}, cachedErr
		}
		return s.materialize(key, remoteIP, suggestedName, source, res, sourcePath)
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-time.After(acquireTimeout):
		return Result{}, errors.New("download concurrency limit")
	}
	if res, sourcePath, cachedErr, ok := s.lookupCache(key, time.Now()); ok {
		if cachedErr != nil {
			return Result{}, cachedErr
		}
		return s.materialize(key, remoteIP, suggestedName, source, res, sourcePath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, key, nil)
	if err != nil {
		return Result{}, err
	}
	agent := "Wget/1.21.4"
	if source == "curl" {
		agent = "curl/8.5.0"
	}
	req.Header.Set("User-Agent", agent)
	resp, err := s.client.Do(req)
	if err != nil {
		s.putCache(key, cacheEntry{time: time.Now(), err: err})
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err = fmt.Errorf("http status %d", resp.StatusCode)
		s.putCache(key, cacheEntry{time: time.Now(), err: err})
		return Result{}, err
	}
	if resp.ContentLength > maxPayloadBytes {
		err = errors.New("payload too large")
		s.putCache(key, cacheEntry{time: time.Now(), err: err})
		return Result{}, err
	}

	ip := sanitizeIP(remoteIP)
	ipDir := filepath.Join(s.baseDir, ip)
	if err := os.MkdirAll(ipDir, 0o700); err != nil {
		return Result{}, err
	}
	tmp, err := os.CreateTemp(ipDir, ".download-*")
	if err != nil {
		return Result{}, err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()
	_ = tmp.Chmod(0o600)

	h := sha256.New()
	var preview []byte
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxPayloadBytes {
				_ = tmp.Close()
				err = errors.New("payload too large")
				s.putCache(key, cacheEntry{time: time.Now(), err: err})
				return Result{}, err
			}
			_, _ = h.Write(buf[:n])
			if len(preview) < previewBytes {
				need := previewBytes - len(preview)
				if n < need {
					need = n
				}
				preview = append(preview, buf[:need]...)
			}
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				_ = tmp.Close()
				return Result{}, werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = tmp.Close()
			return Result{}, rerr
		}
	}
	if err := tmp.Close(); err != nil {
		return Result{}, err
	}
	if total == 0 {
		err = errors.New("empty payload")
		s.putCache(key, cacheEntry{time: time.Now(), err: err})
		return Result{}, err
	}
	sha := hex.EncodeToString(h.Sum(nil))
	suggested := suggestedName
	if strings.TrimSpace(suggested) == "" || expectedBase(suggested) == "-" {
		suggested = urlBase(key)
	}
	name := sanitizeFilename(suggested)
	target := filepath.Join(ipDir, name)
	created := true
	if _, statErr := os.Stat(target); statErr == nil {
		if fileMatches(target, sha, total) {
			created = false
			_ = os.Remove(tmpPath)
		} else {
			target = filepath.Join(ipDir, name+"_"+sha[:12])
			if _, err := os.Stat(target); err == nil {
				if fileMatches(target, sha, total) {
					created = false
					_ = os.Remove(tmpPath)
				}
			}
		}
	}
	if created {
		if err := os.Rename(tmpPath, target); err != nil {
			return Result{}, err
		}
		_ = os.Chmod(target, 0o600)
	}
	res := Result{Path: target, Filename: filepath.Base(target), SHA256: sha, Size: total}
	if created {
		if content, err := readPreview(target); err == nil {
			res.Content = content
		} else if len(preview) > 0 {
			res.Content = preview
		}
		_ = s.appendManifest(ipDir, ip, source, key, target, sha, total, false)
	} else {
		res.Content = preview
	}
	s.putCache(key, cacheEntry{time: time.Now(), res: res, sourcePath: target})
	return res, nil
}

func expectedBase(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Base(p)
}

func fileMatches(path, sha string, size int64) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() != size {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == sha
}

func readPreview(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, previewBytes)
	n, err := io.ReadFull(f, b)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

func (s *Store) materialize(key, remoteIP, suggestedName, source string, cached Result, sourcePath string) (Result, error) {
	ip := sanitizeIP(remoteIP)
	ipDir := filepath.Join(s.baseDir, ip)
	if err := os.MkdirAll(ipDir, 0o700); err != nil {
		return Result{}, err
	}
	suggested := suggestedName
	if strings.TrimSpace(suggested) == "" || expectedBase(suggested) == "-" {
		suggested = urlBase(key)
	}
	name := sanitizeFilename(suggested)
	target := filepath.Join(ipDir, name)
	created := false
	if _, err := os.Stat(target); err == nil {
		if fi, _ := os.Stat(target); fi != nil && fi.Size() == cached.Size {
			// Same cached URL and same size in this IP folder: keep existing file.
		} else {
			suffix := "cached"
			if len(cached.SHA256) >= 12 {
				suffix = cached.SHA256[:12]
			}
			target = filepath.Join(ipDir, name+"_"+suffix)
			if _, err := os.Stat(target); err != nil {
				created = true
			}
		}
	} else {
		created = true
	}
	if created {
		if err := os.Link(sourcePath, target); err != nil {
			if err := copyFile(sourcePath, target); err != nil {
				return Result{}, err
			}
		}
		_ = os.Chmod(target, 0o600)
	}
	res := cached
	res.Path = target
	res.Filename = filepath.Base(target)
	res.Cached = true
	if content, err := readPreview(target); err == nil {
		res.Content = content
	}
	if created {
		_ = s.appendManifest(ipDir, ip, source, key, target, cached.SHA256, cached.Size, true)
	}
	return res, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	_ = tmp.Chmod(0o600)
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return os.Chmod(dst, 0o600)
}

type manifestEntry struct {
	Time     int64  `json:"time"`
	RemoteIP string `json:"remote_ip"`
	Source   string `json:"source"`
	URL      string `json:"url"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Cached   bool   `json:"cached"`
}

func (s *Store) appendManifest(ipDir, remoteIP, source, rawURL, target, sha string, size int64, cached bool) error {
	s.manifestMu.Lock()
	defer s.manifestMu.Unlock()
	rel, err := filepath.Rel(s.baseDir, target)
	if err != nil {
		rel = filepath.Base(target)
	}
	entry := manifestEntry{
		Time:     time.Now().Unix(),
		RemoteIP: remoteIP,
		Source:   source,
		URL:      rawURL,
		File:     rel,
		SHA256:   sha,
		Size:     size,
		Cached:   cached,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(ipDir, "_downloads.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// Download implements the shell.FileDownloader interface.
func (s *Store) Download(remoteIP, rawURL, suggestedName, source string) ([]byte, int64, error) {
	res, err := s.Fetch(remoteIP, rawURL, suggestedName, source)
	if err != nil {
		return nil, 0, err
	}
	return res.Content, res.Size, nil
}

// Capture queues a URL for asynchronous download into the same per-IP
// files/manifest layout used for shell downloads. The queue is bounded so
// hostile HTTP bodies cannot spawn unbounded fetch goroutines.
func (s *Store) Capture(remoteIP, rawURL, suggestedName, source string) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return
	}
	s.captureOnce.Do(func() {
		s.captureQueue = make(chan captureJob, 256)
		for range 2 {
			go func() {
				for job := range s.captureQueue {
					_, _ = s.Fetch(job.remoteIP, job.rawURL, job.suggestedName, job.source)
				}
			}()
		}
	})
	select {
	case s.captureQueue <- captureJob{remoteIP: remoteIP, rawURL: rawURL, suggestedName: suggestedName, source: source}:
	default:
	}
}
