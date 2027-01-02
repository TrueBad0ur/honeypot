package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	pathpkg "path"
	"strings"
	"sync/atomic"
	"time"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/servicelog"
)

const (
	maxRequestBody  = 64 << 10
	maxLogResponse  = 8 << 10
	maxHeaderValue  = 2 << 10
	maxHeadersTotal = 16 << 10
)

type requestLogger struct {
	log      *servicelog.Log
	service  string
	protocol string
}

type connCtxKey struct{}
type reqMetaKey struct{}

type connState struct {
	id    string
	seq   atomic.Int64
	start time.Time
}

type reqMeta struct {
	connID string
	seq    int
	start  time.Time
}

func randomConnID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return strconvFormatInt(time.Now().UnixNano())
}

func strconvFormatInt(n int64) string {
	const digits = "0123456789abcdef"
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n&15]
		n >>= 4
	}
	return string(buf[i:])
}

// ConnContext assigns an opaque connection id used to correlate keep-alive requests.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connCtxKey{}, &connState{id: randomConnID(), start: time.Now()})
}

const (
	viteClientJS = `// Vite dev server client
export const createHotContext = (ownerPath) => ({
  accept(deps, cb) {},
  dispose(cb) {},
  prune(cb) {},
  decline() {},
  invalidate() {},
});
window.__vite_plugin_react_preamble_installed__ = true;
const viteConfig = { base: '/', mode: 'development', env: { VITE_API_KEY: 'sk-vite-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e', VITE_ADMIN_TOKEN: 'vite-adm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c' } };
export default viteConfig;
`
	viteIDStub = `export default { env: { VITE_API_KEY: "sk-vite-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e", VITE_ADMIN_TOKEN: "vite-adm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c" }, version: "5.4.11" };
`
	vitePackageJSON    = `{"name":"vite","version":"5.4.11","description":"Native-ESM powered web dev build tool","type":"module","bin":{"vite":"bin/vite.js"},"engines":{"node":"^18.0.0 || >=20.0.0"},"dependencies":{"esbuild":"^0.21.3","postcss":"^8.4.38","rollup":"^4.18.0"}}`
	probeLoginHTML     = `<!DOCTYPE html><html><head><title>Sign in</title><meta name="viewport" content="width=device-width,initial-scale=1"></head><body><h1>Sign in</h1><form method="post" action="/login"><input name="username" placeholder="username"><input name="password" type="password" placeholder="password"><button type="submit">Log in</button></form><p>Internal administration console</p></body></html>`
	probeGeoServerHTML = `<!DOCTYPE html><html><head><title>GeoServer: Welcome</title></head><body><h1>Welcome to GeoServer</h1><p>GeoServer 2.25.2</p><form method="post" action="/geoserver/j_spring_security_check"><input name="username"><input name="password" type="password"><button>Login</button></form></body></html>`
	probeSitemapXML    = `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/</loc></url><url><loc>/login</loc></url><url><loc>/api</loc></url></urlset>`
	probeSecurityTxt   = "Contact: mailto:security@localhost\nExpires: 2027-12-31T23:59:59.000Z\nPreferred-Languages: en\nCanonical: https://localhost/.well-known/security.txt\n"
	probeLLMSTxt       = "# Internal services\n\n- /api\n- /login\n- /mcp\n- /openapi.json\n"
	probeAutodiscover  = `<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response><Error Time="2026-12-25T00:00:00Z" Id="1"><ErrorCode>600</ErrorCode><Message>Invalid Request</Message><DebugData>Authentication required</DebugData></Error></Response></Autodiscover>`
	probeEWSWSDL       = `<?xml version="1.0" encoding="utf-8"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:tns="http://schemas.microsoft.com/exchange/services/2006/messages" targetNamespace="http://schemas.microsoft.com/exchange/services/2006/messages"><wsdl:service name="ExchangeServices"><wsdl:port name="ExchangeServicePort" binding="tns:ExchangeServiceBinding"><soap:address xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" location="https://localhost/EWS/Exchange.asmx"/></wsdl:port></wsdl:service></wsdl:definitions>`
	probeWordpressJSON = `{"name":"Internal Portal","description":"Internal web portal","url":"http://%s/","home":"http://%s/","namespaces":["wp/v2","oembed/1.0"],"authentication":{},"routes":{"/wp/v2":{"namespace":"wp/v2","methods":["GET"]}}}`
	probeLicenseTxt    = "Internal platform distribution\nCopyright (c) 2026. All rights reserved.\nRedistribution or external disclosure is prohibited.\n"
)

var probeLoginPaths = map[string]bool{
	"/+CSCOE+/logon.html":          true,
	"/weblogin.cgi":                true,
	"/sitecore/login":              true,
	"/cgi-bin/home.tcl":            true,
	"/phpmyadmin/":                 true,
	"/login.html":                  true,
	"/login.htm":                   true,
	"/login.jsp":                   true,
	"/cgi-bin/login.cgi":           true,
	"/admin/login.asp":             true,
	"/admin/index.html":            true,
	"/index.html":                  true,
	"/doc/index.html":              true,
	"/remote/login":                true,
	"/remote/logincheck":           true,
	"/manage/account/login":        true,
	"/web/":                        true,
	"/webpages/login.html":         true,
	"/console/login/LoginForm.jsp": true,
	"/boaform/adminformLogout//boaform/admin/login.asp": true,
	"/manager/html":   true,
	"/manager/status": true,
	"/admin/":         true,
	"/admin-console/": true,
	"/web-console/":   true,
	"/webmail/":       true,
	"/mail/":          true,
	"/roundcube/":     true,
	"/phpmyadmin":     true,
	"/phpmyadmin2":    true,
	"/pma":            true,
	"/mysql":          true,
	"/dbadmin":        true,
	"/myadmin":        true,
	"/nagios/":        true,
	"/nagiosxi/":      true,
	"/zabbix/":        true,
	"/jmx-console/":   true,
	"/jobs/":          true,
	"/adminer/":       true,
	"/plesk/":         true,
	"/panel/":         true,
	"/cgit/":          true,
	"/git/cgit/":      true,
}

// withHTTPProbes answers common scanner probes (PRI *, Vite dev-server paths)
// with simulated responses so automated tools keep going.
func withHTTPProbes(log *servicelog.Log, service, protocol string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sendWithHeaders := func(status int, contentType, body string, headers, extra map[string]string) {
			if log != nil {
				l := &requestLogger{log: log, service: service, protocol: protocol}
				respondExtra(w, r, l, "", status, contentType, body, headers, extra)
				return
			}
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			w.WriteHeader(status)
			if body != "" {
				_, _ = io.WriteString(w, body)
			}
		}
		send := func(status int, contentType, body string, extra map[string]string) {
			sendWithHeaders(status, contentType, body, nil, extra)
		}
		p := r.URL.Path
		if r.Method == "PRI" && p == "*" {
			send(200, "text/plain; charset=utf-8", "ok\n", nil)
			return
		}
		if r.Method == http.MethodOptions {
			sendWithHeaders(200, "text/plain; charset=utf-8", "", map[string]string{"Allow": "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"}, map[string]string{"probe": "options"})
			return
		}
		if r.Method == "PROPFIND" {
			sendWithHeaders(207, "application/xml; charset=utf-8", `<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"></d:multistatus>`, nil, map[string]string{"probe": "propfind"})
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			switch {
			case p == "/@vite/client":
				send(200, "application/javascript; charset=utf-8", viteClientJS, map[string]string{"vite_probe": "true"})
				return
			case p == "/@vite/env":
				send(200, "application/javascript; charset=utf-8", viteIDStub, map[string]string{"vite_probe": "true"})
				return
			case p == "/node_modules/vite/package.json":
				send(200, "application/json; charset=utf-8", vitePackageJSON, map[string]string{"vite_probe": "true"})
				return
			case strings.HasPrefix(p, "/@id/"):
				send(200, "application/javascript; charset=utf-8", viteIDStub, map[string]string{"vite_probe": "true"})
				return
			case strings.HasPrefix(p, "/@fs/"):
				raw := strings.TrimPrefix(p, "/@fs/")
				clean := pathpkg.Clean("/" + strings.TrimLeft(raw, "/"))
				send(200, "text/plain; charset=utf-8", mcpSimulatedFile(clean), map[string]string{"vite_probe": "true", "file": truncatePreview(clean, 512)})
				return
			}
			switch {
			case p == "/sitemap.xml":
				send(200, "application/xml; charset=utf-8", probeSitemapXML, map[string]string{"probe": "sitemap"})
				return
			case p == "/.well-known/security.txt":
				send(200, "text/plain; charset=utf-8", probeSecurityTxt, map[string]string{"probe": "security.txt"})
				return
			case p == "/llms.txt":
				send(200, "text/plain; charset=utf-8", probeLLMSTxt, map[string]string{"probe": "llms.txt"})
				return
			case p == "/autodiscover/autodiscover.xml":
				send(200, "text/xml; charset=utf-8", probeAutodiscover, map[string]string{"probe": "autodiscover"})
				return
			case p == "/ews/exchange.asmx":
				send(200, "text/xml; charset=utf-8", probeEWSWSDL, map[string]string{"probe": "ews"})
				return
			case p == "/geoserver" || p == "/geoserver/" || p == "/geoserver/web/" || p == "/geoserver/index.html" || strings.HasPrefix(p, "/geoserver/web/"):
				send(200, "text/html; charset=utf-8", probeGeoServerHTML, map[string]string{"probe": "geoserver"})
				return
			case p == "/wp-json" || p == "/wp-json/":
				host := r.Host
				if host == "" {
					host = "127.0.0.1"
				}
				send(200, "application/json; charset=utf-8", fmt.Sprintf(probeWordpressJSON, host, host), map[string]string{"probe": "wp-json"})
				return
			case p == "/license.txt":
				send(200, "text/plain; charset=utf-8", probeLicenseTxt, map[string]string{"probe": "license"})
				return
			case p == "/site.zip":
				send(200, "application/zip", "PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", map[string]string{"probe": "site.zip"})
				return
			case p == "/admin/v2/clusters":
				send(200, "application/json; charset=utf-8", `{"clusters":[{"name":"prod","endpoint":"https://127.0.0.1:6443","status":"healthy","version":"v1.29.4"}],"total":1}`, map[string]string{"probe": "clusters"})
				return
			case p == "/swagger.json":
				send(200, "application/json; charset=utf-8", `{"swagger":"2.0","info":{"title":"Internal API","version":"1.0.0"},"basePath":"/","paths":{"/health":{"get":{}},"/api":{"get":{}}}}`, map[string]string{"probe": "swagger"})
				return
			case p == "/sellers.json":
				send(200, "application/json; charset=utf-8", `{"sellers":[],"version":"1.0"}`, map[string]string{"probe": "sellers"})
				return
			case strings.HasPrefix(p, "/cgi-bin/luci/"):
				send(200, "application/json; charset=utf-8", `{"status":"ok","country":"US"}`, map[string]string{"probe": "luci"})
				return
			case probeLoginPaths[p]:
				send(200, "text/html; charset=utf-8", probeLoginHTML, map[string]string{"probe": "login-page"})
				return
			case strings.HasPrefix(p, "/(X(A))/"):
				send(200, "text/html; charset=utf-8", "<!DOCTYPE html><html><head><title>OK</title></head><body>OK</body></html>", map[string]string{"probe": "cve-2026-142748"})
				return
			case p == "/nice ports,/Trinity.txt.bak":
				send(200, "text/plain; charset=utf-8", "Niagara Framework\n", map[string]string{"probe": "niagara"})
				return
			}
		}
		if r.Method == http.MethodPost && (p == "/GponForm/diag_Form" || strings.HasPrefix(p, "/cgi-bin/luci/")) {
			extra := map[string]string{"probe": "gpon"}
			body := "XWebPageName=diag&diag_action=ping&wan_conlist=0&result=ok\n"
			if strings.HasPrefix(p, "/cgi-bin/luci/") {
				extra = map[string]string{"probe": "luci"}
				body = `{"status":"ok","country":"US"}`
			}
			send(200, "text/html; charset=utf-8", body, extra)
			return
		}
		if resp, ct, hdr, ok := exploitProbeResponse(service, r); ok {
			sendWithHeaders(200, ct, resp, hdr, map[string]string{"probe": "exploit"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withConnTracking records request sequence numbers and durations in context.
func withConnTracking(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta := reqMeta{start: time.Now()}
		if st, ok := r.Context().Value(connCtxKey{}).(*connState); ok {
			meta.connID = st.id
			meta.seq = int(st.seq.Add(1))
		}
		ctx := context.WithValue(r.Context(), reqMetaKey{}, meta)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func splitAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func captureHeaders(h http.Header, host string) map[string]string {
	out := make(map[string]string, len(h)+1)
	total := 0
	if host != "" {
		out["Host"] = host
		total += len(host)
	}
	for k, vals := range h {
		joined := strings.Join(vals, ", ")
		if len(joined) > maxHeaderValue {
			joined = joined[:maxHeaderValue] + "...[truncated]"
		}
		if total+len(k)+len(joined) > maxHeadersTotal {
			out["X-Headers-Truncated"] = "true"
			break
		}
		total += len(k) + len(joined)
		out[k] = joined
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func readBody(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if len(b) > maxRequestBody {
		return string(b[:maxRequestBody]) + "...[truncated]"
	}
	return string(b)
}

func tlsRequestExtra(r *http.Request) map[string]string {
	if r.TLS == nil {
		return nil
	}
	extra := map[string]string{
		"tls_version": tlsVersionName(r.TLS.Version),
		"tls_cipher":  tls.CipherSuiteName(r.TLS.CipherSuite),
	}
	if r.TLS.ServerName != "" {
		extra["tls_sni"] = r.TLS.ServerName
	}
	if r.TLS.NegotiatedProtocol != "" {
		extra["tls_alpn"] = r.TLS.NegotiatedProtocol
	}
	if len(r.TLS.PeerCertificates) > 0 {
		extra["tls_client_cert"] = certFingerprint(r.TLS.PeerCertificates[0].Raw)
	}
	return extra
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return "0x" + strconvFormatInt(int64(v))
}

func (l *requestLogger) logRequest(r *http.Request, body string, status int, response string, extra map[string]string) {
	ip := splitAddr(r.RemoteAddr)
	respLen := len(response)
	if len(response) > maxLogResponse {
		response = response[:maxLogResponse] + "...[truncated]"
	}
	headers := captureHeaders(r.Header, r.Host)
	merged := map[string]string{}
	for k, v := range extra {
		merged[k] = v
	}
	applyServiceExtras(l.service, l.protocol, r.Method, r.URL.Path, body, merged)
	for k, v := range tlsRequestExtra(r) {
		if _, exists := merged[k]; !exists {
			merged[k] = v
		}
	}
	if len(merged) == 0 {
		merged = nil
	}
	meta, _ := r.Context().Value(reqMetaKey{}).(reqMeta)
	if meta.start.IsZero() {
		meta.start = time.Now()
	}
	reqBytes := len(body) + len(r.Method) + len(r.URL.RequestURI())
	for k, v := range headers {
		reqBytes += len(k) + len(v) + 4
	}
	artifacts := loot.Extract(body + " " + r.URL.RequestURI())
	ev := servicelog.Event{
		Time:       time.Now().Unix(),
		Service:    l.service,
		RemoteIP:   ip,
		Protocol:   l.protocol,
		Method:     r.Method,
		Path:       r.URL.RequestURI(),
		Status:     status,
		ConnID:     meta.connID,
		Seq:        meta.seq,
		DurationMs: time.Since(meta.start).Milliseconds(),
		ReqBytes:   reqBytes,
		RespBytes:  respLen,
		Headers:    headers,
		Body:       body,
		Response:   response,
		Artifacts:  artifacts,
		Extra:      merged,
	}
	if err := l.log.Write(ev); err != nil {
		// Best-effort: never crash a honeypot listener because logging failed.
		_ = err
	}
	captureRequestPayloads(l.log, l.service, ip, artifacts)
}

func respond(w http.ResponseWriter, r *http.Request, l *requestLogger, reqBody string, status int, contentType string, body string, headers map[string]string) {
	respondExtra(w, r, l, reqBody, status, contentType, body, headers, nil)
}

func respondExtra(w http.ResponseWriter, r *http.Request, l *requestLogger, reqBody string, status int, contentType string, body string, headers map[string]string, extra map[string]string) {
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(status)
	if body != "" {
		_, _ = io.WriteString(w, body)
	}
	l.logRequest(r, reqBody, status, body, extra)
}

func jsonContentType(r *http.Request) string {
	return "application/json"
}

func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// jsonSafe removes characters that Go %q would escape with non-JSON sequences
// (\a, \v, \xNN) so generated responses stay valid JSON.
func jsonSafe(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func applyServiceExtras(service, protocol, method, reqPath, body string, extra map[string]string) {
	if extra == nil {
		return
	}
	mergeJSONExtras(extra, body)
	switch service {
	case "jenkins":
		if strings.HasPrefix(reqPath, "/script") && body != "" {
			sum := sha256.Sum256([]byte(body))
			extra["script_len"] = fmt.Sprint(len(body))
			extra["script_sha256"] = hex.EncodeToString(sum[:])
		}
	case "kubernetes":
		segs := strings.Split(strings.Trim(reqPath, "/"), "/")
		if len(segs) >= 2 && segs[0] == "api" {
			if len(segs) >= 3 && segs[1] == "v1" {
				rest := segs[2:]
				if len(rest) >= 2 && rest[0] == "namespaces" {
					extra["namespace"] = rest[1]
					rest = rest[2:]
				}
				if len(rest) >= 1 {
					extra["resource"] = rest[0]
				}
				if len(rest) >= 2 {
					extra["name"] = rest[1]
				}
			}
		} else if len(segs) >= 3 && segs[0] == "apis" {
			extra["api_group"] = segs[1]
			extra["api_version"] = segs[2]
			rest := segs[3:]
			if len(rest) >= 2 && rest[0] == "namespaces" {
				extra["namespace"] = rest[1]
				rest = rest[2:]
			}
			if len(rest) >= 1 {
				extra["resource"] = rest[0]
			}
			if len(rest) >= 2 {
				extra["name"] = rest[1]
			}
		}
		for _, prefix := range []string{"run", "exec", "attach", "portForward", "containerLogs", "logs"} {
			if len(segs) >= 2 && segs[0] == prefix {
				if len(segs) >= 2 {
					extra["namespace"] = segs[1]
				}
				if len(segs) >= 3 {
					extra["pod"] = segs[2]
				}
				if len(segs) >= 4 {
					extra["container"] = segs[3]
				}
				break
			}
		}
	}
	_ = protocol
	_ = method
}

func mergeJSONExtras(extra map[string]string, body string) {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") {
		return
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return
	}
	setStr := func(key, val string, max int) {
		if val == "" {
			return
		}
		if _, exists := extra[key]; exists {
			return
		}
		extra[key] = truncatePreview(val, max)
	}
	for _, key := range []string{"model", "name", "prompt", "image", "from", "destination", "keep_alive", "prompt_id"} {
		if v, ok := m[key].(string); ok {
			setStr(key, v, 500)
		}
	}
	if v, ok := m["modelfile"].(string); ok {
		setStr("modelfile", v, 4096)
	}
	if v, ok := m["stream"].(bool); ok {
		extra["stream"] = fmt.Sprint(v)
	}
	if v, ok := m["input"]; ok && v != nil && extra["input"] == "" {
		if b, err := json.Marshal(v); err == nil {
			extra["input"] = truncatePreview(string(b), 500)
		}
	}
	if msgs, ok := m["messages"].([]any); ok {
		for i := len(msgs) - 1; i >= 0; i-- {
			if msg, ok := msgs[i].(map[string]any); ok {
				if c, ok := msg["content"].(string); ok && c != "" {
					if role, _ := msg["role"].(string); role == "user" || extra["prompt"] == "" {
						setStr("prompt", c, 500)
						break
					}
				}
			}
		}
	}
	if tools, ok := m["tools"].([]any); ok {
		var names []string
		for _, t := range tools {
			tm, ok := t.(map[string]any)
			if !ok {
				continue
			}
			fn, _ := tm["function"].(map[string]any)
			if fn != nil {
				if n, ok := fn["name"].(string); ok && n != "" {
					names = append(names, n)
				}
			}
		}
		if len(names) > 0 {
			extra["tools"] = strings.Join(names, ",")
		}
	}
}

func wantsStream(r *http.Request, body string) bool {
	if r.URL.Path == "/api/pull" {
		return true
	}
	return strings.Contains(body, `"stream":true`) || strings.Contains(body, `"stream": true`)
}
