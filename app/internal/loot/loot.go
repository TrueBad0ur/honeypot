package loot

import (
	"encoding/base64"
	"net"
	"net/url"
	"regexp"
	"strings"
)

type Artifact struct {
	Type    string `json:"type"`
	Value   string `json:"value"`
	Context string `json:"context,omitempty"`
}

var (
	urlRe    = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `]+`)
	ipRe     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|ru|cn|io|xyz|top|info|biz|me|cc|tk|ml|ga|cf|gq|site|online|club|pro|pw|su|ws|link|live|icu|cfd|sbs|shop|cyou|rest|bond|dev|app|cloud)\b`)
	base64Re = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)
	sshKeyRe = regexp.MustCompile(`(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{40,}`)
	walletRe = regexp.MustCompile(`\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})\b`)

	privateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	jwtRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	cloudKeyRe   = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	ipv6Re       = regexp.MustCompile(`(?i)\b[0-9a-f:]{2,39}\b`)
)

// Extract pulls URLs, IPs, domains, credentials, keys, wallets and base64
// payloads (including decoded scripts and URLs) out of attacker input.
func Extract(text string) []Artifact {
	seen := make(map[string]bool)
	var result []Artifact
	add := func(typ, value, ctx string) {
		value = strings.TrimRight(strings.TrimSpace(value), ".,;:!?)]}'\"")
		if value == "" || seen[typ+"\x00"+value] {
			return
		}
		seen[typ+"\x00"+value] = true
		if len(ctx) > 240 {
			ctx = ctx[:240] + "..."
		}
		result = append(result, Artifact{Type: typ, Value: value, Context: ctx})
	}
	snippet := func(s string, loc []int) string {
		if loc == nil || loc[0] < 0 || loc[1] > len(s) {
			return s
		}
		start := loc[0] - 80
		if start < 0 {
			start = 0
		}
		end := loc[1] + 80
		if end > len(s) {
			end = len(s)
		}
		return s[start:end]
	}

	scan := func(s string) {
		for _, loc := range urlRe.FindAllStringIndex(s, -1) {
			add("url", s[loc[0]:loc[1]], snippet(s, loc))
		}
		for _, loc := range ipRe.FindAllStringIndex(s, -1) {
			if validIPv4(s[loc[0]:loc[1]]) {
				add("ip", s[loc[0]:loc[1]], snippet(s, loc))
			}
		}
		for _, loc := range ipv6Re.FindAllStringIndex(s, -1) {
			cand := s[loc[0]:loc[1]]
			if strings.Count(cand, ":") >= 2 && validIPv6(cand) {
				add("ip", cand, snippet(s, loc))
			}
		}
		for _, loc := range domainRe.FindAllStringIndex(s, -1) {
			start := loc[0]
			if start > 0 {
				prev := s[start-1]
				// Skip filenames/paths and subdomain fragments already covered by URL matches.
				if prev == '/' && !(start >= 2 && s[start-2] == '/') {
					continue
				}
				if prev == '.' || prev == '@' || prev == '-' {
					continue
				}
			}
			add("domain", strings.ToLower(s[loc[0]:loc[1]]), snippet(s, loc))
		}
		for _, loc := range sshKeyRe.FindAllStringIndex(s, -1) {
			add("ssh_key", s[loc[0]:loc[1]], snippet(s, loc))
		}
		for _, loc := range walletRe.FindAllStringIndex(s, -1) {
			add("wallet", s[loc[0]:loc[1]], snippet(s, loc))
		}
		for _, loc := range privateKeyRe.FindAllStringIndex(s, -1) {
			add("private_key", s[loc[0]:loc[1]], snippet(s, loc))
		}
		for _, loc := range jwtRe.FindAllStringIndex(s, -1) {
			add("jwt", s[loc[0]:loc[1]], snippet(s, loc))
		}
		for _, loc := range cloudKeyRe.FindAllStringIndex(s, -1) {
			add("cloud_key", s[loc[0]:loc[1]], snippet(s, loc))
		}
	}

	scan(text)

	// Form-urlencoded bodies (e.g. Jenkins script=, Jupyter login) are decoded too.
	if strings.Contains(text, "%") {
		if decoded, err := url.QueryUnescape(text); err == nil && decoded != text {
			scan(decoded)
		}
	}

	for _, m := range base64Re.FindAllString(text, -1) {
		if len(m)%4 != 0 {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(m)
		if err != nil || len(decoded) < 12 {
			continue
		}
		add("base64", m, m)
		dtext := string(decoded)
		before := len(result)
		scan(dtext)
		for i := before; i < len(result); i++ {
			result[i].Context = "base64-decoded"
		}
		if printableRatio(decoded) >= 0.85 {
			val := strings.TrimSpace(dtext)
			if len(val) > 8192 {
				val = val[:8192] + "...[truncated]"
			}
			add("decoded_script", val, "base64-decoded")
		}
	}
	return result
}

func validIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

func validIPv6(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil || !strings.Contains(s, ":") {
		return false
	}
	return ip.To4() == nil
}

func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	ok := 0
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
			ok++
		}
	}
	return float64(ok) / float64(len(b))
}
