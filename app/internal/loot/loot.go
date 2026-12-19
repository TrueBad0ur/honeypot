package loot

import (
	"encoding/base64"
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
)

// Extract pulls URLs, IPs, domains and base64 payloads out of attacker input.
func Extract(text string) []Artifact {
	seen := make(map[string]bool)
	var result []Artifact
	add := func(typ, value string) {
		value = strings.TrimRight(value, ".,;:!?)]}'\"")
		if value == "" || seen[typ+"\x00"+value] {
			return
		}
		seen[typ+"\x00"+value] = true
		result = append(result, Artifact{Type: typ, Value: value, Context: text})
	}
	for _, m := range urlRe.FindAllString(text, -1) {
		add("url", m)
	}
	for _, m := range ipRe.FindAllString(text, -1) {
		if validIPv4(m) {
			add("ip", m)
		}
	}
	for _, loc := range domainRe.FindAllStringIndex(text, -1) {
		start := loc[0]
		if start > 0 {
			prev := text[start-1]
			// Skip filenames/paths and subdomain fragments already covered by URL matches.
			if prev == '/' && !(start >= 2 && text[start-2] == '/') {
				continue
			}
			if prev == '.' || prev == '@' || prev == '-' {
				continue
			}
		}
		add("domain", strings.ToLower(text[loc[0]:loc[1]]))
	}
	for _, m := range sshKeyRe.FindAllString(text, -1) {
		add("ssh_key", strings.TrimSpace(m))
	}
	for _, m := range walletRe.FindAllString(text, -1) {
		add("wallet", m)
	}
	for _, m := range base64Re.FindAllString(text, -1) {
		if len(m)%4 != 0 {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(m)
		if err != nil || len(decoded) < 12 {
			continue
		}
		add("base64", m)
		dtext := string(decoded)
		for _, u := range urlRe.FindAllString(dtext, -1) {
			add("url", u)
		}
		for _, ip := range ipRe.FindAllString(dtext, -1) {
			if validIPv4(ip) {
				add("ip", ip)
			}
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
