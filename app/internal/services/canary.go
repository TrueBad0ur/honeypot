package services

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

var canarySeen sync.Map

// withCanary inspects every HTTP request for planted canary credentials and
// records a separate canary event when a stolen token is replayed against any
// honeypot service.
func withCanary(log *servicelog.Log, service, protocol string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if log != nil {
			for _, tok := range detectCanaryTokens(r) {
				logCanaryHit(log, r, service, protocol, tok)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func detectCanaryTokens(r *http.Request) []canary.Token {
	var b strings.Builder
	b.WriteString(r.URL.RequestURI())
	b.WriteByte('\n')
	b.WriteString(r.URL.Path)
	b.WriteByte('\n')
	b.WriteString(r.Host)
	b.WriteByte('\n')
	for k, vals := range r.Header {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(vals, " "))
		b.WriteByte('\n')
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "basic ") {
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len("basic "):])); err == nil {
			b.Write(dec)
			b.WriteByte('\n')
		}
	}
	for _, header := range []string{"X-Registry-Auth", "X-Registry-Config", "X-Docker-Token"} {
		val := strings.TrimSpace(r.Header.Get(header))
		if val == "" {
			continue
		}
		if dec, err := base64.StdEncoding.DecodeString(val); err == nil {
			b.Write(dec)
			b.WriteByte('\n')
		}
	}
	for _, vals := range r.URL.Query() {
		for _, v := range vals {
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	if r.Body != nil && r.ContentLength > 0 && r.ContentLength <= maxRequestBody {
		data, _ := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(data))
		b.Write(data)
		b.WriteByte('\n')
	}
	return canary.Match(b.String())
}

func canaryFileForPath(target, host string) (string, bool) {
	switch target {
	case "/etc/kubernetes/admin.conf", "/root/.kube/config", "/home/jovyan/.kube/config", "/var/jenkins_home/.kube/config", "/.kube/config":
		return canary.Kubeconfig(host), true
	case "/root/.docker/config.json", "/home/jovyan/.docker/config.json", "/var/jenkins_home/.docker/config.json", "/.docker/config.json":
		return canary.DockerConfig(host), true
	case "/root/.netrc", "/home/jovyan/.netrc", "/var/jenkins_home/.netrc", "/.netrc":
		return canary.Netrc(host), true
	case "/root/.git-credentials", "/home/jovyan/.git-credentials", "/var/jenkins_home/.git-credentials", "/.git-credentials":
		return canary.GitCredentials(host), true
	case "/root/.config/litellm/config.yaml", "/home/jovyan/.config/litellm/config.yaml", "/var/jenkins_home/.config/litellm/config.yaml", "/.config/litellm/config.yaml":
		return canary.LiteLLMConfig(host), true
	case "/etc/etcd/etcd.conf", "/root/.etcdctl.conf", "/home/jovyan/.etcdctl.conf":
		return canary.EtcdConfig(host), true
	}
	return "", false
}

func logCanaryHit(log *servicelog.Log, r *http.Request, service, protocol string, tok canary.Token) {
	ip := splitAddr(r.RemoteAddr)
	key := tok.ID + "|" + ip + "|" + service
	if _, loaded := canarySeen.LoadOrStore(key, time.Now()); loaded {
		return
	}
	preview := tok.Value
	if len(preview) > 24 {
		preview = preview[:16] + "..." + preview[len(preview)-6:]
	}
	extra := map[string]string{
		"canary_id":          tok.ID,
		"canary_kind":        tok.Kind,
		"canary_source":      tok.Source,
		"canary_description": tok.Description,
		"canary_preview":     preview,
		"target_service":     service,
		"target_protocol":    protocol,
		"target_method":      r.Method,
		"target_path":        r.URL.RequestURI(),
	}
	if ua := r.Header.Get("User-Agent"); ua != "" {
		extra["user_agent"] = truncatePreview(ua, 256)
	}
	meta, _ := r.Context().Value(reqMetaKey{}).(reqMeta)
	ev := servicelog.Event{
		Time:     time.Now().Unix(),
		Service:  "canary",
		RemoteIP: ip,
		Protocol: protocol,
		Method:   r.Method,
		Path:     r.URL.RequestURI(),
		ConnID:   meta.connID,
		Seq:      meta.seq,
		Response: "canary token reused in " + service + " request",
		Extra:    extra,
	}
	_ = log.Write(ev)
}
