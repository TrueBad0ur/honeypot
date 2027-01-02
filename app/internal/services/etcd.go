package services

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"ssh-honeypot/internal/servicelog"
)

const etcdHeaderJSON = `{"cluster_id":"14841639068965178418","member_id":"10276657743932975437","revision":"123456","raft_term":"2"}`

const etcdV2RootJSON = `{"action":"get","node":{"key":"/","dir":true,"modifiedIndex":1229,"createdIndex":1229,"nodes":[{"key":"/registry","dir":true,"modifiedIndex":1230,"createdIndex":1230,"nodes":[{"key":"/registry/secrets","dir":true,"modifiedIndex":1231,"createdIndex":1231,"nodes":[{"key":"/registry/secrets/db","value":"postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod","modifiedIndex":1234,"createdIndex":1234}]}]},{"key":"/kubeadm","dir":true,"modifiedIndex":1235,"createdIndex":1235,"nodes":[{"key":"/kubeadm/token","value":"abcdef.0123456789abcdef","modifiedIndex":1235,"createdIndex":1235}]},{"key":"/config","value":"{\"api_key\":\"sk-cfg-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\"}","modifiedIndex":1236,"createdIndex":1236}]}}`

const etcdV2RegistryJSON = `{"action":"get","node":{"key":"/registry","dir":true,"modifiedIndex":1230,"createdIndex":1230,"nodes":[{"key":"/registry/secrets","dir":true,"modifiedIndex":1231,"createdIndex":1231,"nodes":[{"key":"/registry/secrets/db","value":"postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod","modifiedIndex":1234,"createdIndex":1234}]}]}}`

const etcdV2SecretsJSON = `{"action":"get","node":{"key":"/registry/secrets","dir":true,"modifiedIndex":1231,"createdIndex":1231,"nodes":[{"key":"/registry/secrets/db","value":"postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod","modifiedIndex":1234,"createdIndex":1234}]}}`

const etcdV2KubeadmJSON = `{"action":"get","node":{"key":"/kubeadm","dir":true,"modifiedIndex":1235,"createdIndex":1235,"nodes":[{"key":"/kubeadm/token","value":"abcdef.0123456789abcdef","modifiedIndex":1235,"createdIndex":1235}]}}`

const etcdV2ConfigJSON = `{"action":"get","node":{"key":"/config","value":"{\"api_key\":\"sk-cfg-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\"}","modifiedIndex":1236,"createdIndex":1236}}`

const etcdV2MembersJSON = `{"members":[{"id":"10276657743932975437","name":"etcd-0","peerURLs":["http://127.0.0.1:2380"],"clientURLs":["http://127.0.0.1:2379"]}]}`

const etcdV2StatsSelfJSON = `{"name":"etcd-0","id":"10276657743932975437","state":"StateLeader","startTime":"2024-01-10T12:00:00Z","leaderInfo":{"leader":"10276657743932975437","startTime":"2024-01-10T12:00:00Z","uptime":"1045h22m10s"},"recvAppendRequestCnt":12345,"sendAppendRequestCnt":12344,"recvPkgRate":0,"sendPkgRate":0}`

const etcdV2StatsStoreJSON = `{"getsSuccess":12345,"getsFail":0,"setsSuccess":42,"setsFail":0,"deleteSuccess":0,"deleteFail":0,"updateSuccess":0,"updateFail":0,"createSuccess":7,"createFail":0,"compareAndSwapSuccess":0,"compareAndSwapFail":0,"compareAndDeleteSuccess":0,"compareAndDeleteFail":0,"expireCount":0,"watchers":0}`

const etcdV2StatsLeaderJSON = `{"leader":"10276657743932975437","followers":{"10276657743932975437":{"counts":{"fail":0,"success":12344}}}}`

const etcdV3MembersJSON = `{"header":` + etcdHeaderJSON + `,"members":[{"ID":"10276657743932975437","name":"etcd-0","peerURLs":["http://127.0.0.1:2380"],"clientURLs":["http://127.0.0.1:2379"],"isLearner":false}]}`

const etcdMaintenanceStatusJSON = `{"header":` + etcdHeaderJSON + `,"version":"3.5.15","dbSize":"20480","leader":"10276657743932975437","raftIndex":"123456","raftTerm":"2","raftAppliedIndex":"123456","dbSizeInUse":"20480","isLearner":false,"members":[{"ID":"10276657743932975437","name":"etcd-0","peerURLs":["http://127.0.0.1:2380"],"clientURLs":["http://127.0.0.1:2379"]}]}`

// serviceUUID returns a deterministic UUID-shaped identifier derived from seed.
func serviceUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	h := hex.EncodeToString(sum[:16])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func decodeBase64(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return string(b), true
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return string(b), true
	}
	return s, false
}

func base64DecodedPrintable(s string) string {
	decoded, ok := decodeBase64(s)
	if !ok || !utf8.ValidString(decoded) {
		return s
	}
	for _, r := range decoded {
		if r != '\n' && r != '\r' && r != '\t' && !unicode.IsPrint(r) {
			return s
		}
	}
	return decoded
}

func etcdV2Exists(key string) bool {
	switch key {
	case "/registry", "/registry/secrets", "/registry/secrets/db", "/kubeadm", "/kubeadm/token", "/config":
		return true
	}
	return false
}

func etcdV2Lookup(key string) string {
	switch key {
	case "/":
		return etcdV2RootJSON
	case "/registry":
		return etcdV2RegistryJSON
	case "/registry/secrets":
		return etcdV2SecretsJSON
	case "/kubeadm":
		return etcdV2KubeadmJSON
	case "/config":
		return etcdV2ConfigJSON
	}
	value := "b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1"
	if strings.HasSuffix(key, "/token") {
		value = "abcdef.0123456789abcdef"
	} else if strings.HasSuffix(key, "/password") {
		value = "b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1"
	}
	b, _ := json.Marshal(map[string]any{
		"action": "get",
		"node": map[string]any{
			"key":           key,
			"value":         value,
			"modifiedIndex": 1237,
			"createdIndex":  1237,
		},
	})
	return string(b)
}

func EtcdHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "etcd", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		if strings.HasPrefix(p, "/v3alpha/") {
			p = "/v3/" + strings.TrimPrefix(p, "/v3alpha/")
		}
		headers := map[string]string{
			"X-Etcd-Index":     "123456",
			"X-Etcd-Member-ID": "10276657743932975437",
			"X-Etcd-Raft-Term": "2",
		}
		if resp, ct, ok := decoySecretResponse(r); ok {
			respond(w, r, l, body, 200, ct, resp, headers)
			return
		}

		switch {
		case r.Method == http.MethodGet && (p == "/" || p == ""):
			respond(w, r, l, body, 200, jsonContentType(r), `{"etcdserver":"3.5.15","etcdcluster":"3.5.0","status":"ok","auth":"enabled","endpoints":["http://127.0.0.1:2379"],"keys":["/registry/secrets","/kubeadm/token","/config"],"quota-backend-bytes":2147483648}`, headers)
		case r.Method == http.MethodGet && p == "/version":
			respond(w, r, l, body, 200, jsonContentType(r), `{"etcdserver":"3.5.15","etcdcluster":"3.5.0"}`, headers)
		case r.Method == http.MethodGet && (p == "/v2/members" || strings.HasPrefix(p, "/v2/members/")):
			respond(w, r, l, body, 200, jsonContentType(r), etcdV2MembersJSON, headers)
		case r.Method == http.MethodGet && (p == "/v2/stats/self" || p == "/v2/stats/self/"):
			respond(w, r, l, body, 200, jsonContentType(r), etcdV2StatsSelfJSON, headers)
		case r.Method == http.MethodGet && (p == "/v2/stats/store" || p == "/v2/stats/store/"):
			respond(w, r, l, body, 200, jsonContentType(r), etcdV2StatsStoreJSON, headers)
		case r.Method == http.MethodGet && (p == "/v2/stats/leader" || p == "/v2/stats/leader/"):
			respond(w, r, l, body, 200, jsonContentType(r), etcdV2StatsLeaderJSON, headers)
		case r.Method == http.MethodGet && (p == "/v2/machines" || p == "/v2/machines/"):
			respond(w, r, l, body, 200, jsonContentType(r), `["http://127.0.0.1:2379"]`, headers)
		case r.Method == http.MethodPost && p == "/v3/cluster/member/list":
			respond(w, r, l, body, 200, jsonContentType(r), etcdV3MembersJSON, headers)
		case r.Method == http.MethodGet && p == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", headers)
		case r.Method == http.MethodGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", headers)
		case r.Method == http.MethodGet && p == "/sitemap.xml":
			respond(w, r, l, body, 200, "application/xml", `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>`, headers)
		case r.Method == http.MethodGet && p == "/health":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "true", headers)
		case r.Method == http.MethodGet && p == "/metrics":
			metrics := "# HELP etcd_server_has_leader Whether or not a leader exists.\n# TYPE etcd_server_has_leader gauge\netcd_server_has_leader 1\n# HELP etcd_mvcc_db_total_size_in_bytes Total size of the underlying database.\n# TYPE etcd_mvcc_db_total_size_in_bytes gauge\netcd_mvcc_db_total_size_in_bytes 20480\n"
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", metrics, headers)
		case r.Method == http.MethodGet && (p == "/v2/keys" || strings.HasPrefix(p, "/v2/keys/")):
			key := strings.TrimPrefix(p, "/v2/keys")
			if key == "" {
				key = "/"
			}
			respond(w, r, l, body, 200, jsonContentType(r), etcdV2Lookup(key), headers)
		case r.Method == http.MethodPut && strings.HasPrefix(p, "/v2/keys/"):
			key := strings.TrimPrefix(p, "/v2/keys")
			value := ""
			if vals, err := url.ParseQuery(body); err == nil {
				value = vals.Get("value")
			}
			extra := map[string]string{"key": truncatePreview(key, 512)}
			if value != "" {
				extra["value"] = truncatePreview(value, 4096)
			}
			action := "create"
			if etcdV2Exists(key) {
				action = "set"
			}
			respBytes, _ := json.Marshal(map[string]any{
				"action": action,
				"node": map[string]any{
					"key":           key,
					"value":         value,
					"modifiedIndex": 1237,
					"createdIndex":  1237,
				},
			})
			respondExtra(w, r, l, body, 200, jsonContentType(r), string(respBytes), headers, extra)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/v2/keys/"):
			key := strings.TrimPrefix(p, "/v2/keys")
			extra := map[string]string{"key": truncatePreview(key, 512)}
			respBytes, _ := json.Marshal(map[string]any{
				"action": "delete",
				"node": map[string]any{
					"key":           key,
					"modifiedIndex": 1238,
					"createdIndex":  1238,
				},
				"prevNode": map[string]any{
					"key":           key,
					"value":         "b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1",
					"modifiedIndex": 1236,
					"createdIndex":  1236,
				},
			})
			respondExtra(w, r, l, body, 200, jsonContentType(r), string(respBytes), headers, extra)
		case r.Method == http.MethodPost && p == "/v3/kv/range":
			var req struct {
				Key      string `json:"key"`
				RangeEnd string `json:"range_end"`
			}
			_ = json.Unmarshal([]byte(body), &req)
			prefix, ok := decodeBase64(req.Key)
			if !ok {
				prefix = req.Key
			}
			if prefix == "" {
				prefix = "/"
			}
			extra := map[string]string{"prefix": truncatePreview(prefix, 512)}
			base := strings.TrimRight(prefix, "/")
			key1 := jsonSafe(req.Key)
			if key1 == "" || base == "" {
				key1 = base64.StdEncoding.EncodeToString([]byte("/registry/secrets/db"))
			}
			key2 := base64.StdEncoding.EncodeToString([]byte(base + "/config"))
			val1 := base64.StdEncoding.EncodeToString([]byte("postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod"))
			val2 := base64.StdEncoding.EncodeToString([]byte(`{"api_key":"sk-cfg-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e"}`))
			resp := fmt.Sprintf(`{"header":%s,"kvs":[{"key":%q,"value":%q,"create_revision":"1","mod_revision":"123456","version":"1"},{"key":%q,"value":%q,"create_revision":"2","mod_revision":"123456","version":"1"}],"count":"2"}`, etcdHeaderJSON, key1, val1, key2, val2)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case r.Method == http.MethodPost && p == "/v3/kv/put":
			var req struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			}
			_ = json.Unmarshal([]byte(body), &req)
			extra := map[string]string{}
			if req.Key != "" {
				extra["key"] = truncatePreview(base64DecodedPrintable(req.Key), 1024)
			}
			if req.Value != "" {
				extra["value"] = truncatePreview(base64DecodedPrintable(req.Value), 4096)
			}
			resp := fmt.Sprintf(`{"header":%s}`, etcdHeaderJSON)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case r.Method == http.MethodPost && p == "/v3/kv/delete_range":
			var req struct {
				Key      string `json:"key"`
				RangeEnd string `json:"range_end"`
			}
			_ = json.Unmarshal([]byte(body), &req)
			extra := map[string]string{}
			if req.Key != "" {
				extra["key"] = truncatePreview(base64DecodedPrintable(req.Key), 1024)
			}
			if req.RangeEnd != "" {
				extra["range_end"] = truncatePreview(base64DecodedPrintable(req.RangeEnd), 1024)
			}
			resp := fmt.Sprintf(`{"header":%s}`, etcdHeaderJSON)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case (r.Method == http.MethodGet || r.Method == http.MethodPost) && p == "/v3/maintenance/status":
			respond(w, r, l, body, 200, jsonContentType(r), etcdMaintenanceStatusJSON, headers)
		case (r.Method == http.MethodGet || r.Method == http.MethodPost) && (p == "/v3/member/list" || p == "/v3/cluster/member/list"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"header":{"cluster_id":"14841639068965178418","member_id":"10276657743932975437","revision":"42","raft_term":"3"},"members":[{"ID":"10276657743932975437","name":"etcd-prod-1","peerURLs":["http://etcd:2380"],"clientURLs":["http://etcd:2379"]}]}`, headers)
		case (r.Method == http.MethodGet || r.Method == http.MethodPost) && p == "/v3/kv/range":
			respond(w, r, l, body, 200, jsonContentType(r), `{"header":{"cluster_id":"14841639068965178418","member_id":"10276657743932975437","revision":"42","raft_term":"3"},"kvs":[],"count":"0"}`, headers)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), `{"error":"not found","code":404,"message":"etcdserver: requested resource not found"}`, headers)
		}
	})
}
