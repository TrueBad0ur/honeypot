package sshserver

import (
	"fmt"
	"strings"
	"testing"

	"ssh-honeypot/internal/shell"
)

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
