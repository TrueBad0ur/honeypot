package services

import (
	"net/url"
	"regexp"
	"strings"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/payloads"
	"ssh-honeypot/internal/servicelog"
)

var (
	shellVariableRe = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*`)
	captureArchs    = []string{"x86_64", "aarch64", "armv7l", "armv6l", "x86", "mips", "mipsel", "powerpc"}
)

// captureRequestPayloads saves payload URLs found in HTTP request bodies/paths
// into the same per-IP files/manifest layout as SSH and Telnet downloads.
func captureRequestPayloads(log *servicelog.Log, service, remoteIP string, artifacts []loot.Artifact) {
	if log == nil {
		return
	}
	store := payloads.ForDir(log.Dir())
	seen := map[string]bool{}
	queued := 0
	for _, a := range artifacts {
		if a.Type != "url" || queued >= 12 {
			continue
		}
		for _, raw := range expandCapturedURL(a.Value) {
			if raw == "" || seen[raw] || !capturableURL(raw) {
				continue
			}
			seen[raw] = true
			store.Capture(remoteIP, raw, "", "http:"+service)
			queued++
			if queued >= 12 {
				break
			}
		}
	}
}

func cleanCapturedURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.IndexAny(raw, "|`"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.Index(raw, "&&"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.Index(raw, ";"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimRight(raw, ".,;:!?)]}'\"")
	if dec, err := url.PathUnescape(raw); err == nil && dec != raw && (strings.HasPrefix(dec, "http://") || strings.HasPrefix(dec, "https://")) {
		raw = dec
	}
	return raw
}

func expandCapturedURL(raw string) []string {
	clean := cleanCapturedURL(raw)
	if clean == "" {
		return nil
	}
	if !shellVariableRe.MatchString(clean) {
		return []string{clean}
	}
	out := make([]string, 0, len(captureArchs))
	seen := map[string]bool{}
	for _, arch := range captureArchs {
		u := shellVariableRe.ReplaceAllString(clean, arch)
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

func capturableURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".example.com") || strings.HasSuffix(host, ".example") ||
		strings.HasSuffix(host, ".test") || strings.HasSuffix(host, ".invalid") {
		return false
	}
	return true
}
