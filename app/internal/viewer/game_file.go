package viewer

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func safeGameIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" || strings.Contains(ip, "/") || strings.Contains(ip, "\\") || strings.Contains(ip, "..") {
		return ""
	}
	return strings.NewReplacer(":", "_").Replace(ip)
}

func (s *Server) handleGameFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	ip := safeGameIP(q.Get("ip"))
	file := strings.TrimSpace(q.Get("file"))
	if ip == "" || file == "" || filepath.Base(file) != file || strings.Contains(file, "..") {
		http.Error(w, "invalid file", http.StatusBadRequest)
		return
	}
	lower := strings.ToLower(file)
	var contentType string
	switch {
	case strings.HasSuffix(lower, ".webm"):
		contentType = "video/webm"
	case strings.HasSuffix(lower, ".mp4"):
		contentType = "video/mp4"
	case strings.HasSuffix(lower, ".json"):
		contentType = "application/json"
	default:
		http.Error(w, "unsupported file type", http.StatusBadRequest)
		return
	}
	path := filepath.Join(s.cfg.Log.Dir(), "files", ip, file)
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to open file", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `inline; filename="`+file+`"`)
	w.Header().Set("Cache-Control", "private, max-age=60")
	http.ServeContent(w, r, file, info.ModTime(), f)
}
