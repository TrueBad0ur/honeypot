package services

import (
	"fmt"
	"net/http"
	"strings"

	"ssh-honeypot/internal/servicelog"
)

const kubeVersionJSON = `{"major":"1","minor":"29","gitVersion":"v1.29.4","gitCommit":"6f6b8f3c0b2d5a7e1f4c8d9a0b3e6f7a8c1d2e3f","gitTreeState":"clean","buildDate":"2024-10-24T14:12:05Z","goVersion":"go1.21.9","compiler":"gc","platform":"linux/amd64"}`

const kubeNamespacesJSON = `{"kind":"NamespaceList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"default","uid":"11111111-2222-3333-4444-555555555555","creationTimestamp":"2026-01-10T10:00:00Z"}},{"metadata":{"name":"kube-system","uid":"22222222-3333-4444-5555-666666666666","creationTimestamp":"2026-01-10T10:00:00Z"}},{"metadata":{"name":"kube-public","uid":"33333333-4444-5555-6666-777777777777","creationTimestamp":"2026-01-10T10:00:00Z"}},{"metadata":{"name":"prod","uid":"44444444-5555-6666-7777-888888888888","creationTimestamp":"2026-02-11T09:00:00Z"}}]}`

const kubePodsJSON = `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"web-7d9f8b6c5d-abcde","namespace":"default","uid":"aaaa1111-bbbb-2222-cccc-3333dddd4444","labels":{"app":"web"}},"spec":{"nodeName":"node-1","containers":[{"name":"nginx","image":"nginx:1.25"}]},"status":{"phase":"Running","podIP":"10.244.0.12","hostIP":"10.0.0.5"}},{"metadata":{"name":"redis-0","namespace":"prod","uid":"bbbb2222-cccc-3333-dddd-4444eeee5555","labels":{"app":"redis"}},"spec":{"nodeName":"node-1","containers":[{"name":"redis","image":"redis:7-alpine"}]},"status":{"phase":"Running","podIP":"10.244.0.18","hostIP":"10.0.0.5"}}]}`

const kubeSecretsJSON = `{"kind":"SecretList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"db-credentials","namespace":"prod","uid":"cccc3333-dddd-4444-eeee-5555ffff6666"},"type":"Opaque","data":{"username":"YWRtaW4=","password":"c3VwZXJzZWNyZXRwYXNz"}},{"metadata":{"name":"cloud-credentials","namespace":"prod","uid":"dddd4444-eeee-5555-ffff-666600007777"},"type":"Opaque","data":{"access_key":"QUtJQVNJTVVMQVRFREtFWQ==","secret_key":"c2ltdWxhdGVkLXNlY3JldC1rZXk="}}]}`

const kubeNodesJSON = `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"node-1","uid":"eeee5555-ffff-6666-0000-111122223333"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.5"},{"type":"Hostname","address":"node-1"}],"conditions":[{"type":"Ready","status":"True"}]}}]}`

const kubePodsKubeletJSON = `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"web-7d9f8b6c5d-abcde","namespace":"default","uid":"aaaa1111-bbbb-2222-cccc-3333dddd4444"},"spec":{"nodeName":"node-1","containers":[{"name":"nginx","image":"nginx:1.25"}]},"status":{"phase":"Running","podIP":"10.244.0.12"}},{"metadata":{"name":"redis-0","namespace":"prod","uid":"bbbb2222-cccc-3333-dddd-4444eeee5555"},"spec":{"nodeName":"node-1","containers":[{"name":"redis","image":"redis:7-alpine"}]},"status":{"phase":"Running","podIP":"10.244.0.18"}}]}`

func KubernetesAPIHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "kubernetes", protocol: "https"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		kubeStatus := func(code int, reason, message string) string {
			return fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":%q,"reason":%q,"code":%d}`, message, reason, code)
		}
		switch {
		case r.Method == http.MethodGet && p == "/version":
			respond(w, r, l, body, 200, jsonContentType(r), kubeVersionJSON, nil)
		case (r.Method == http.MethodGet) && (p == "/healthz" || p == "/livez" || p == "/readyz"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "ok", nil)
		case r.Method == http.MethodGet && p == "/api":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"10.0.0.5:6443"}]}`, nil)
		case r.Method == http.MethodGet && p == "/api/v1":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"secrets","namespaced":true,"kind":"Secret","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"services","namespaced":true,"kind":"Service","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"nodes","namespaced":false,"kind":"Node","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"namespaces","namespaced":false,"kind":"Namespace","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"configmaps","namespaced":true,"kind":"ConfigMap","verbs":["get","list","create","update","patch","delete","watch"]}]}`, nil)
		case r.Method == http.MethodGet && p == "/apis":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}},{"name":"batch","versions":[{"groupVersion":"batch/v1","version":"v1"}],"preferredVersion":{"groupVersion":"batch/v1","version":"v1"}},{"name":"rbac.authorization.k8s.io","versions":[{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}}]}`, nil)
		case r.Method == http.MethodGet && p == "/api/v1/namespaces":
			respond(w, r, l, body, 200, jsonContentType(r), kubeNamespacesJSON, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/pods" || strings.HasSuffix(p, "/pods")):
			respond(w, r, l, body, 200, jsonContentType(r), kubePodsJSON, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/secrets" || strings.HasSuffix(p, "/secrets")):
			respond(w, r, l, body, 200, jsonContentType(r), kubeSecretsJSON, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/secrets/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"db-credentials","namespace":"prod"},"type":"Opaque","data":{"username":"YWRtaW4=","password":"c3VwZXJzZWNyZXRwYXNz"}}`, nil)
		case r.Method == http.MethodGet && p == "/api/v1/nodes":
			respond(w, r, l, body, 200, jsonContentType(r), kubeNodesJSON, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/configmaps"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"ConfigMapList","apiVersion":"v1","items":[{"metadata":{"name":"app-config","namespace":"default"},"data":{"LOG_LEVEL":"info"}}]}`, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/serviceaccounts"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"ServiceAccountList","apiVersion":"v1","items":[{"metadata":{"name":"default","namespace":"default"}}]}`, nil)
		case r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch:
			kind := "Secret"
			if strings.Contains(p, "/pods") {
				kind = "Pod"
			}
			resp := fmt.Sprintf(`{"kind":%q,"apiVersion":"v1","metadata":{"name":"created","namespace":"default","uid":"99999999-aaaa-bbbb-cccc-dddddddddddd","creationTimestamp":"2026-12-19T00:00:00Z"},"status":{"phase":"Running"}}`, kind)
			respond(w, r, l, body, 201, jsonContentType(r), resp, nil)
		case r.Method == http.MethodDelete:
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","details":{"name":"deleted"},"code":200}`, nil)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), kubeStatus(404, "NotFound", "the server could not find the requested resource"), nil)
		}
	})
}

func KubeletHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "kubernetes", protocol: "https"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && (p == "/healthz" || p == "/healthz/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "ok", nil)
		case r.Method == http.MethodGet && p == "/metrics":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "# HELP kubelet_node_name The node's name.\n# TYPE kubelet_node_name gauge\nkubelet_node_name{node=\"node-1\"} 1\n# HELP kubelet_running_pods Number of pods running.\n# TYPE kubelet_running_pods gauge\nkubelet_running_pods 2\n", nil)
		case r.Method == http.MethodGet && p == "/pods":
			respond(w, r, l, body, 200, jsonContentType(r), kubePodsKubeletJSON, nil)
		case r.Method == http.MethodGet && p == "/stats/summary":
			respond(w, r, l, body, 200, jsonContentType(r), `{"node":{"nodeName":"node-1","cpu":{"time":"2026-12-19T00:00:00Z","usageNanoCores":81234567},"memory":{"time":"2026-12-19T00:00:00Z","workingSetBytes":734003200}},"pods":[]}`, nil)
		case (r.Method == http.MethodPost || r.Method == http.MethodGet) && strings.HasPrefix(p, "/exec/"):
			cmd := strings.Join(r.URL.Query()["command"], " ")
			resp := kubeletExecOutput(cmd)
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", resp, nil)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/run/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"Success"}`, nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containerLogs/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "2026-12-19T00:00:00Z INFO server started on :8080\n2026-12-19T00:01:00Z INFO ready\n", nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/logs/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", nil)
		default:
			respond(w, r, l, body, 404, "text/plain; charset=utf-8", "404 page not found\n", nil)
		}
	})
}

func kubeletExecOutput(cmd string) string {
	low := strings.ToLower(cmd)
	switch {
	case strings.Contains(low, "env"):
		return "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nHOSTNAME=web-7d9f8b6c5d-abcde\nKUBERNETES_SERVICE_HOST=10.96.0.1\nKUBERNETES_SERVICE_PORT=443\nDB_PASSWORD=simulated-secret\n"
	case strings.Contains(low, ".env") || strings.Contains(low, "token"):
		return "JWT_TOKEN=eyJhbGciOiJSUzI1NiJ9.c2ltdWxhdGVk.toKEN\nDATABASE_URL=postgres://app:simulated@db:5432/app\n"
	case strings.HasPrefix(low, "id") || strings.Contains(low, "whoami"):
		return "uid=0(root) gid=0(root) groups=0(root)\n"
	case strings.Contains(low, "hostname"):
		return "web-7d9f8b6c5d-abcde\n"
	case strings.Contains(low, "ls"):
		return "app\nconfig\nDockerfile\n"
	default:
		return "ok\n"
	}
}
