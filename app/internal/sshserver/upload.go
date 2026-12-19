package sshserver

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	maxStoredUploadBytes  = 64 << 20
	uploadStoreDir        = "uploads"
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

type uploadManifestEntry struct {
	Time     int64  `json:"time"`
	RemoteIP string `json:"remote_ip"`
	Source   string `json:"source"`
	Filename string `json:"filename"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

func (s *Server) saveUpload(remoteIP, filename, source, shaHex string, size int64, tmpPath string, data []byte) string {
	if s == nil || s.log == nil || shaHex == "" || size <= 0 || size > maxStoredUploadBytes {
		return ""
	}
	baseDir := filepath.Join(s.log.Dir(), "files")
	dir := filepath.Join(baseDir, uploadStoreDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	target := filepath.Join(dir, shaHex)
	rel := filepath.Join(uploadStoreDir, shaHex)
	if st, err := os.Stat(target); err == nil && st.Size() == size {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
		return rel
	}
	tmp := tmpPath
	createdTemp := false
	if tmp == "" {
		if len(data) == 0 {
			return ""
		}
		f, err := os.CreateTemp(dir, ".upload-*")
		if err != nil {
			return ""
		}
		tmp = f.Name()
		createdTemp = true
		_ = f.Chmod(0o600)
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return ""
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return ""
		}
	}
	if createdTemp {
		defer func() { _ = os.Remove(tmp) }()
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, target); err != nil {
		if st, statErr := os.Stat(target); statErr == nil && st.Size() == size {
			return rel
		}
		return ""
	}
	_ = os.Chmod(target, 0o600)
	entry := uploadManifestEntry{
		Time:     time.Now().Unix(),
		RemoteIP: remoteIP,
		Source:   source,
		Filename: filename,
		File:     filepath.ToSlash(rel),
		SHA256:   shaHex,
		Size:     size,
	}
	if line, err := json.Marshal(entry); err == nil {
		if f, err := os.OpenFile(filepath.Join(dir, "_uploads.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	}
	return rel
}

func (s *Server) logUploadData(sess ssh.Session, filename, source string, totalSize int64, shaHex string, full, preview []byte, tmpPath string) {
	if len(preview) > 2048 {
		preview = preview[:2048]
	}
	ip := remoteIP(sess.RemoteAddr())
	var saveData []byte
	if source != "scp" || totalSize <= maxUploadCapture {
		saveData = full
	}
	storedRel := s.saveUpload(ip, filename, source, shaHex, totalSize, tmpPath, saveData)
	extra := map[string]string{
		"username":   sess.User(),
		"session_id": sess.Context().SessionID(),
		"filename":   filename,
		"size":       strconv.FormatInt(totalSize, 10),
		"sha256":     shaHex,
		"source":     source,
	}
	if storedRel != "" {
		extra["stored_file"] = filepath.ToSlash(filepath.Join("files", storedRel))
	}
	body := printableUploadPreview(preview)
	ev := servicelog.Event{
		Time:     time.Now().Unix(),
		Service:  "ssh",
		RemoteIP: ip,
		Protocol: "ssh",
		ConnID:   s.connIDFor(sess.RemoteAddr()),
		Method:   "upload",
		Path:     filename,
		Status:   200,
		Body:     body,
		Extra:    extra,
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
		var tmpFile *os.File
		var tmpPath string
		if size > 0 && size <= maxStoredUploadBytes && s.log != nil {
			dir := filepath.Join(s.log.Dir(), "files", uploadStoreDir)
			if err := os.MkdirAll(dir, 0o700); err == nil {
				if f, err := os.CreateTemp(dir, ".upload-*"); err == nil {
					_ = f.Chmod(0o600)
					tmpFile = f
					tmpPath = f.Name()
				}
			}
		}
		cleanupTmp := func() {
			if tmpFile != nil {
				_ = tmpFile.Close()
				tmpFile = nil
			}
			if tmpPath != "" {
				_ = os.Remove(tmpPath)
				tmpPath = ""
			}
		}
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
				if tmpFile != nil {
					if _, werr := tmpFile.Write(buf[:read]); werr != nil {
						_ = tmpFile.Close()
						tmpFile = nil
						_ = os.Remove(tmpPath)
						tmpPath = ""
					}
				}
				remaining -= int64(read)
			}
			if rerr != nil {
				cleanupTmp()
				return
			}
		}
		if tmpFile != nil {
			if err := tmpFile.Close(); err != nil {
				_ = os.Remove(tmpPath)
				tmpPath = ""
			}
			tmpFile = nil
		}
		ack, aerr := rd.ReadByte()
		if aerr != nil || ack != 0 {
			if tmpPath != "" {
				_ = os.Remove(tmpPath)
			}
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
		shaHex := hex.EncodeToString(h.Sum(nil))
		s.logUploadData(sess, finalName, "scp", size, shaHex, captured, preview, tmpPath)
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}
}
