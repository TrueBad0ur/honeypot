package payloads

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestStoreDownloadsPerIPAndCaches(t *testing.T) {
	body := []byte("\x7fELFreal-download")
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	logsDir := t.TempDir()
	store := newStore(filepath.Join(logsDir, "files"), true)
	url := srv.URL + "/i?token=abc"
	res, err := store.Fetch("203.0.113.7", url, "/tmp/i", "wget")
	if err != nil {
		t.Fatal(err)
	}
	if res.Cached || res.Size != int64(len(body)) || res.Filename != "i" {
		t.Fatalf("first result = %+v", res)
	}
	wantSHA := sha256.Sum256(body)
	if res.SHA256 != hex.EncodeToString(wantSHA[:]) {
		t.Fatalf("sha = %s", res.SHA256)
	}
	path1 := filepath.Join(logsDir, "files", "203.0.113.7", "i")
	if res.Path != path1 {
		t.Fatalf("path = %s want %s", res.Path, path1)
	}
	got, err := os.ReadFile(path1)
	if err != nil || string(got) != string(body) {
		t.Fatalf("saved = %q err=%v", got, err)
	}
	if fi, err := os.Stat(path1); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v err=%v", fi.Mode().Perm(), err)
	}
	manifest1, err := os.ReadFile(filepath.Join(logsDir, "files", "203.0.113.7", "_downloads.jsonl"))
	if err != nil || !strings.Contains(string(manifest1), url) || !strings.Contains(string(manifest1), "wget") {
		t.Fatalf("manifest = %q err=%v", manifest1, err)
	}

	// Same URL from another IP is served from the URL cache and hardlinked.
	res2, err := store.Fetch("198.51.100.9", url, "", "curl")
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Cached || hits.Load() != 1 {
		t.Fatalf("second result cached=%v hits=%d", res2.Cached, hits.Load())
	}
	path2 := filepath.Join(logsDir, "files", "198.51.100.9", "i")
	fi1, err1 := os.Stat(path1)
	fi2, err2 := os.Stat(path2)
	if err1 != nil || err2 != nil || !os.SameFile(fi1, fi2) {
		t.Fatalf("hardlink check: %v %v same=%v", err1, err2, err1 == nil && err2 == nil && os.SameFile(fi1, fi2))
	}
	manifest2, err := os.ReadFile(filepath.Join(logsDir, "files", "198.51.100.9", "_downloads.jsonl"))
	if err != nil || !strings.Contains(string(manifest2), `"cached":true`) || !strings.Contains(string(manifest2), "curl") {
		t.Fatalf("manifest2 = %q err=%v", manifest2, err)
	}

	// Repeat from the same IP does not fetch again or create duplicates.
	before, _ := os.ReadDir(filepath.Join(logsDir, "files", "203.0.113.7"))
	res3, err := store.Fetch("203.0.113.7", url, "/tmp/i", "wget")
	if err != nil || hits.Load() != 1 || res3.Path != path1 {
		t.Fatalf("third result = %+v err=%v hits=%d", res3, err, hits.Load())
	}
	after, _ := os.ReadDir(filepath.Join(logsDir, "files", "203.0.113.7"))
	if len(after) != len(before) {
		t.Fatalf("duplicate files: before=%d after=%d", len(before), len(after))
	}
}

func TestStoreBlocksPrivateTargets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should-not-download"))
	}))
	defer srv.Close()

	store := newStore(filepath.Join(t.TempDir(), "files"), false)
	if _, err := store.Fetch("203.0.113.7", srv.URL+"/i", "i", "wget"); err == nil {
		t.Fatal("downloaded loopback target")
	}
	if _, err := store.Fetch("203.0.113.7", "http://169.254.169.254/latest/meta-data", "meta", "wget"); err == nil {
		t.Fatal("downloaded link-local target")
	}
	if _, err := store.Fetch("203.0.113.7", "file:///etc/passwd", "passwd", "wget"); err == nil {
		t.Fatal("downloaded file scheme")
	}
}

func TestStoreCaptureAsync(t *testing.T) {
	requested := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested <- struct{}{}
		_, _ = w.Write([]byte("\x7fELFcaptured"))
	}))
	defer srv.Close()

	logsDir := t.TempDir()
	base := filepath.Join(logsDir, "files")
	store := newStore(base, true)
	store.Capture("203.0.113.7", srv.URL+"/spider.x86_64", "", "http:astra")
	select {
	case <-requested:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not fetch URL")
	}
	target := filepath.Join(base, "203.0.113.7", "spider.x86_64")
	deadline := time.Now().Add(3 * time.Second)
	for {
		if data, err := os.ReadFile(target); err == nil && string(data) == "\x7fELFcaptured" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("captured payload file not written")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestStoreCachedFailureAndTempCleanup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "missing", http.StatusNotFound)
	}))
	defer srv.Close()

	logsDir := t.TempDir()
	base := filepath.Join(logsDir, "files")
	ipDir := filepath.Join(base, "203.0.113.7")
	if err := os.MkdirAll(ipDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ipDir, "i"), []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(ipDir, ".download-123")
	if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newStore(base, true)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale temp file not cleaned: %v", err)
	}
	url := srv.URL + "/i"
	if _, err := store.Fetch("203.0.113.7", url, "i", "wget"); err == nil {
		t.Fatal("expected first fetch error")
	}
	if _, err := store.Fetch("203.0.113.7", url, "i", "wget"); err == nil {
		t.Fatal("expected cached fetch error")
	}
}
