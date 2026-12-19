package sshserver

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gliderlabs/ssh"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/servicelog"
)

const maxUploadCapture = 256 << 10

const (
	fakeUploadedBinary    = "\x7fELF\x02\x01\x01\x00SIMULATED-UPLOADED-PAYLOAD\n"
	maxSharedUploadsPerIP = 128
	maxSharedUploadBytes  = 64 << 10
	maxSharedUploadIPs    = 256
)

func (s *Server) rememberUpload(ip, path, content string) {
	if ip == "" || path == "" {
		return
	}
	if len(content) > maxSharedUploadBytes {
		content = content[:maxSharedUploadBytes]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sharedUploads == nil {
		s.sharedUploads = map[string]map[string]string{}
	}
	if s.sharedOrder == nil {
		s.sharedOrder = map[string][]string{}
	}
	files := s.sharedUploads[ip]
	if files == nil {
		files = map[string]string{}
		s.sharedUploads[ip] = files
	}
	order := s.sharedOrder[ip]
	if _, exists := files[path]; !exists {
		order = append(order, path)
	}
	files[path] = content
	for len(files) > maxSharedUploadsPerIP && len(order) > 0 {
		old := order[0]
		order = order[1:]
		delete(files, old)
	}
	s.sharedOrder[ip] = order
	if len(s.sharedUploads) > maxSharedUploadIPs {
		for other := range s.sharedUploads {
			if other != ip {
				delete(s.sharedUploads, other)
				delete(s.sharedOrder, other)
				break
			}
		}
	}
}

func (s *Server) logUploadData(sess ssh.Session, filename, source string, totalSize int64, shaHex string, full, preview []byte) {
	if len(preview) > 2048 {
		preview = preview[:2048]
	}
	body := printableUploadPreview(preview)
	ev := servicelog.Event{
		Time:     time.Now().Unix(),
		Service:  "ssh",
		RemoteIP: remoteIP(sess.RemoteAddr()),
		Protocol: "ssh",
		ConnID:   s.connIDFor(sess.RemoteAddr()),
		Method:   "upload",
		Path:     filename,
		Status:   200,
		Body:     body,
		Extra: map[string]string{
			"username":   sess.User(),
			"session_id": sess.Context().SessionID(),
			"filename":   filename,
			"size":       strconv.FormatInt(totalSize, 10),
			"sha256":     shaHex,
			"source":     source,
		},
		Artifacts: []loot.Artifact{{
			Type:    "uploaded_file",
			Value:   filename,
			Context: fmt.Sprintf("sha256=%s size=%d", shaHex, totalSize),
		}},
	}
	if st := s.getSessionState(sess); st != nil {
		stored := full
		if stored == nil && totalSize > 0 {
			stored = []byte(fakeUploadedBinary)
		}
		st.WriteFile(filename, string(stored), false)
		s.rememberUpload(st.RemoteIP, st.ResolvePath(filename), string(stored))
	}
	if s.log != nil {
		if err := s.log.Write(ev); err != nil {
			_ = err
		}
	}
}

func printableUploadPreview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	ok := 0
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			ok++
		}
	}
	if float64(ok)/float64(len(b)) >= 0.8 && utf8.Valid(b) {
		return string(b)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(b)
}

func (s *Server) handleSCP(sess ssh.Session, raw string) {
	fields := strings.Fields(raw)
	sink := false
	target := ""
	for i := 1; i < len(fields); i++ {
		a := fields[i]
		if strings.HasPrefix(a, "-") && a != "--" {
			if strings.Contains(a[1:], "t") {
				sink = true
			}
			continue
		}
		target = strings.Trim(a, "\"'")
	}
	if !sink {
		// Download direction: respond with a protocol error for the client.
		_, _ = sess.Write([]byte{1})
		return
	}
	if target == "" {
		target = "."
	}
	rd := bufio.NewReader(sess)
	_, _ = sess.Write([]byte{0})
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "T") || strings.HasPrefix(line, "E") {
			_, _ = sess.Write([]byte{0})
			if strings.HasPrefix(line, "E") {
				return
			}
			continue
		}
		if !strings.HasPrefix(line, "C") {
			_, _ = sess.Write([]byte{1})
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 3 {
			_, _ = sess.Write([]byte{1})
			return
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 {
			_, _ = sess.Write([]byte{1})
			return
		}
		name := parts[2]
		_, _ = sess.Write([]byte{0})
		h := sha256.New()
		var full []byte
		var preview []byte
		remaining := size
		buf := make([]byte, 32<<10)
		for remaining > 0 {
			n := int64(len(buf))
			if remaining < n {
				n = remaining
			}
			read, rerr := rd.Read(buf[:n])
			if read > 0 {
				h.Write(buf[:read])
				if len(preview) < 2048 {
					need := 2048 - len(preview)
					if read < need {
						need = read
					}
					preview = append(preview, buf[:need]...)
				}
				if len(full) < maxUploadCapture {
					need := maxUploadCapture - len(full)
					if read < need {
						need = read
					}
					full = append(full, buf[:need]...)
				}
				remaining -= int64(read)
			}
			if rerr != nil {
				return
			}
		}
		ack, aerr := rd.ReadByte()
		if aerr != nil || ack != 0 {
			if aerr == nil {
				_, _ = sess.Write([]byte{1})
			}
			return
		}
		_, _ = sess.Write([]byte{0})
		finalName := name
		if target != "." && !strings.HasSuffix(target, "/") {
			finalName = target
		} else if target != "." {
			finalName = strings.TrimRight(target, "/") + "/" + name
		}
		var captured []byte
		if size <= maxUploadCapture {
			captured = full
		}
		s.logUploadData(sess, finalName, "scp", size, hex.EncodeToString(h.Sum(nil)), captured, preview)
	}
}
