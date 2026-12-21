package sshserver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/shell"
)

func TestSaveUploadStoredAndDeduped(t *testing.T) {
	logsDir := t.TempDir()
	log, err := servicelog.Open(logsDir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{log: log}
	data := []byte("malware sample bytes")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])

	rel := srv.saveUpload("203.0.113.9", "/var/tmp/a", "scp", sha, int64(len(data)), "", data)
	if rel != filepath.Join("uploads", sha) {
		t.Fatalf("saveUpload rel = %q", rel)
	}
	saved := filepath.Join(logsDir, "files", "uploads", sha)
	if got, err := os.ReadFile(saved); err != nil || string(got) != string(data) {
		t.Fatalf("saved upload = %q, %v", got, err)
	}
	if rel2 := srv.saveUpload("203.0.113.10", "/tmp/b", "sftp", sha, int64(len(data)), "", data); rel2 != rel {
		t.Fatalf("dedup rel = %q, want %q", rel2, rel)
	}
	manifestPath := filepath.Join(logsDir, "files", "uploads", "_uploads.jsonl")
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(manifest), "\n"); got != 1 {
		t.Fatalf("manifest lines = %d, want 1", got)
	}

	data2 := []byte("second sample")
	sum2 := sha256.Sum256(data2)
	sha2 := hex.EncodeToString(sum2[:])
	dir := filepath.Join(logsDir, "files", "uploads")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data2); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if rel := srv.saveUpload("203.0.113.9", "/var/tmp/tmp-sample", "scp", sha2, int64(len(data2)), tmpPath, nil); rel != filepath.Join("uploads", sha2) {
		t.Fatalf("tmp saveUpload rel = %q", rel)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("temp upload still exists after save: %v", err)
	}
	if rel := srv.saveUpload("203.0.113.9", "/var/tmp/big", "scp", "deadbeef", maxStoredUploadBytes+1, "", data); rel != "" {
		t.Fatalf("oversized upload stored: %q", rel)
	}
}

func TestSharedUploadVisibleAfterSessionCreated(t *testing.T) {
	s := &Server{}
	st := shell.NewSession("root", "box", shell.PersonaForSession("seed-late"))
	st.RemoteIP = "203.0.113.55"
	// The command session is opened before the concurrent SCP upload finishes.
	s.applySharedUploads(st.RemoteIP, st)
	s.rememberUpload(st.RemoteIP, "/var/tmp/ZmDTXlne", fakeUploadedBinary)
	out := s.emulateCommand(st, "cd /var/tmp && chmod +x ZmDTXlne && ./ZmDTXlne >/dev/null 2>&1 & disown")
	if out != "" {
		t.Fatalf("late shared upload execution = %q", out)
	}
}

func TestSharedUploadVisibleAcrossSessions(t *testing.T) {
	s := &Server{}
	s.rememberUpload("203.0.113.9", "/var/tmp/payload", fakeUploadedBinary)
	s.rememberUpload("203.0.113.10", "/var/tmp/payload", "other")

	st := shell.NewSession("root", "box", shell.PersonaForSession("seed-a"))
	st.RemoteIP = "203.0.113.9"
	s.applySharedUploads(st.RemoteIP, st)
	content, ok := st.ReadFile("/var/tmp/payload")
	if !ok || content != fakeUploadedBinary {
		t.Fatalf("shared upload = %q, %v", content, ok)
	}
	out := st.Emulate("cd /var/tmp && chmod +x payload && ./payload >/dev/null 2>&1 & disown")
	if strings.Contains(out, "command not found") {
		t.Errorf("uploaded payload execution = %q", out)
	}

	other := shell.NewSession("root", "box", shell.PersonaForSession("seed-b"))
	other.RemoteIP = "203.0.113.10"
	s.applySharedUploads(other.RemoteIP, other)
	if content, ok := other.ReadFile("/var/tmp/payload"); !ok || content != "other" {
		t.Fatalf("other IP upload = %q, %v", content, ok)
	}

	for i := 0; i < maxSharedUploadsPerIP+5; i++ {
		s.rememberUpload("203.0.113.11", fmt.Sprintf("/var/tmp/f%d", i), "x")
	}
	if got := len(s.sharedUploads["203.0.113.11"]); got != maxSharedUploadsPerIP {
		t.Errorf("shared upload eviction = %d, want %d", got, maxSharedUploadsPerIP)
	}
}
