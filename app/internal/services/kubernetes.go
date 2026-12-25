package services

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

const kubeVersionJSON = `{"major":"1","minor":"29","gitVersion":"v1.29.4","gitCommit":"6f6b8f3c0b2d5a7e1f4c8d9a0b3e6f7a8c1d2e3f","gitTreeState":"clean","buildDate":"2024-10-24T14:12:05Z","goVersion":"go1.21.9","compiler":"gc","platform":"linux/amd64"}`

const kubeNamespacesJSON = `{"kind":"NamespaceList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"default","uid":"11111111-2222-3333-4444-555555555555","creationTimestamp":"2026-01-10T10:00:00Z"}},{"metadata":{"name":"kube-system","uid":"22222222-3333-4444-5555-666666666666","creationTimestamp":"2026-01-10T10:00:00Z"}},{"metadata":{"name":"kube-public","uid":"33333333-4444-5555-6666-777777777777","creationTimestamp":"2026-01-10T10:00:00Z"}},{"metadata":{"name":"prod","uid":"44444444-5555-6666-7777-888888888888","creationTimestamp":"2026-02-11T09:00:00Z"}}]}`

const kubePodsJSON = `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"web-7d9f8b6c5d-abcde","namespace":"default","uid":"aaaa1111-bbbb-2222-cccc-3333dddd4444","labels":{"app":"web"},"creationTimestamp":"2026-12-15T10:00:00Z"},"spec":{"nodeName":"node-1","serviceAccountName":"default","containers":[{"name":"nginx","image":"nginx:1.25","env":[{"name":"NODE_ENV","value":"production"}]}]},"status":{"phase":"Running","podIP":"10.244.0.12","hostIP":"10.0.0.5","containerStatuses":[{"name":"nginx","ready":true,"restartCount":0}]}},{"metadata":{"name":"redis-0","namespace":"prod","uid":"bbbb2222-cccc-3333-dddd-4444eeee5555","labels":{"app":"redis"},"creationTimestamp":"2026-12-10T08:00:00Z"},"spec":{"nodeName":"node-1","serviceAccountName":"redis-operator","containers":[{"name":"redis","image":"redis:7-alpine"}]},"status":{"phase":"Running","podIP":"10.244.0.18","hostIP":"10.0.0.5"}},{"metadata":{"name":"kube-apiserver-web18","namespace":"kube-system","uid":"eeee6666-ffff-7777-8888-99990000aaaa","labels":{"component":"kube-apiserver"},"creationTimestamp":"2026-01-10T10:00:00Z"},"spec":{"nodeName":"node-1","serviceAccountName":"default","hostNetwork":true,"containers":[{"name":"kube-apiserver","image":"registry.k8s.io/kube-apiserver:v1.29.4"}]},"status":{"phase":"Running","podIP":"10.0.0.5","hostIP":"10.0.0.5"}}]}`

const kubeSecretsJSON = `{"kind":"SecretList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"db-credentials","namespace":"prod","uid":"cccc3333-dddd-4444-eeee-5555ffff6666"},"type":"Opaque","data":{"username":"YWRtaW4=","password":"c3VwZXJzZWNyZXRwYXNz"}},{"metadata":{"name":"cloud-credentials","namespace":"prod","uid":"dddd4444-eeee-5555-ffff-666600007777"},"type":"Opaque","data":{"access_key":"QUtJQVNJTVVMQVRFREtFWQ==","secret_key":"c2ltdWxhdGVkLXNlY3JldC1rZXk=","region":"dXMtZWFzdC0x"}},{"metadata":{"name":"default-token-x7k2p","namespace":"default","uid":"eeee7777-8888-9999-aaaa-111122223333"},"type":"kubernetes.io/service-account-token","data":{"ca.crt":"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSURDVENDQWZHZ0F3SUJBZ0lVU2ltdWxhdGVkQ0EzMjQKIy0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0=","namespace":"ZGVmYXVsdA==","token":"ZXlKaGJHY2lPaUpTVXpJMU5pSXNJbXRwWkNJNkltTmhibUZ5ZVMxcmRXSmxJbjAuZXlKemRXSWlPaUp6ZVhOMFpXMDZjMlZ5ZG1salpXRmpZMjkxYm5RNmEzVmlaUzF6ZVhOMFpXMDZZMngxYzNSbGNpMWhaRzFwYmkxellTSXNJbU5oYm1GeWVTSTZJblJ5ZFdVaWZRLmMybHRkV3hoZEdWa0xXTmhibUZ5ZVMxemFXZHVZWFIxY21V"}},{"metadata":{"name":"dockerconfigjson","namespace":"prod","uid":"ffff8888-9999-aaaa-bbbb-222233334444"},"type":"kubernetes.io/dockerconfigjson","data":{".dockerconfigjson":"eyJhdXRocyI6eyJyZWdpc3RyeS5wcm9kLmxvY2FsIjp7InVzZXJuYW1lIjoiYWRtaW4iLCJwYXNzd29yZCI6InNpbXVsYXRlZCIsImF1dGgiOiJZV1J0YVc0NmMybHRkV3hoZEdWayJ9fX0="}},{"metadata":{"name":"telegram-bot-token","namespace":"prod","uid":"aaaa9999-bbbb-cccc-dddd-eeee11112222"},"type":"Opaque","data":{"token":"MTIzNDU2Nzg5OkFBSF9zaW11bGF0ZWRfYm90X3Rva2VuXzdmM2E5YzJl"}}]}`

const kubeNodesJSON = `{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"node-1","uid":"eeee5555-ffff-6666-0000-111122223333","labels":{"kubernetes.io/hostname":"node-1","kubernetes.io/os":"linux"}},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.5"},{"type":"Hostname","address":"node-1"}],"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"kernelVersion":"6.1.0-21-amd64","osImage":"Debian GNU/Linux 12 (bookworm)","containerRuntimeVersion":"containerd://1.7.15","kubeletVersion":"v1.29.4","architecture":"amd64"}}}]}`

const kubeServiceAccountsJSON = `{"kind":"ServiceAccountList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"default","namespace":"default"}},{"metadata":{"name":"redis-operator","namespace":"prod"}},{"metadata":{"name":"cluster-admin-sa","namespace":"kube-system"}}]}`

const kubePodsKubeletJSON = `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"web-7d9f8b6c5d-abcde","namespace":"default","uid":"aaaa1111-bbbb-2222-cccc-3333dddd4444"},"spec":{"nodeName":"node-1","serviceAccountName":"default","containers":[{"name":"nginx","image":"nginx:1.25"}]},"status":{"phase":"Running","podIP":"10.244.0.12"}},{"metadata":{"name":"redis-0","namespace":"prod","uid":"bbbb2222-cccc-3333-dddd-4444eeee5555"},"spec":{"nodeName":"node-1","serviceAccountName":"redis-operator","containers":[{"name":"redis","image":"redis:7-alpine"}]},"status":{"phase":"Running","podIP":"10.244.0.18"}},{"metadata":{"name":"kube-apiserver-web18","namespace":"kube-system","uid":"eeee6666-ffff-7777-8888-99990000aaaa"},"spec":{"nodeName":"node-1","serviceAccountName":"default","hostNetwork":true,"containers":[{"name":"kube-apiserver","image":"registry.k8s.io/kube-apiserver:v1.29.4"}]},"status":{"phase":"Running","podIP":"10.0.0.5"}}]}`

const kubeStatusJSON = `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"the server could not find the requested resource","reason":"NotFound","code":404}`

func KubernetesAPIHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "kubernetes", protocol: "https"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		extra := map[string]string{}
		kubeStatus := func(code int, reason, message string) string {
			return fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":%q,"reason":%q,"code":%d}`, message, reason, code)
		}
		if resp, ct, ok := decoySecretResponse(r); ok {
			respond(w, r, l, body, 200, ct, resp, nil)
			return
		}
		if r.Method == http.MethodGet && (p == "/sse" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")) && (p == "/sse" || p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			respond(w, r, l, body, 200, "text/event-stream", mcpSSE, nil)
			return
		}
		if r.Method == http.MethodGet && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			resp := mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, kubernetesMCPServer)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
			return
		}
		if r.Method == http.MethodPost && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/" || p == "/messages") {
			resp := mcpJSONRPCResponse(body, kubernetesMCPServer)
			if resp == "" {
				respond(w, r, l, body, 202, jsonContentType(r), "", nil)
				return
			}
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
			return
		}
		switch {
		case r.Method == http.MethodGet && (p == "/" || p == ""):
			respond(w, r, l, body, 200, jsonContentType(r), `{"paths":["/api","/api/v1","/apis","/version","/healthz","/openapi/v2"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"10.0.0.5:6443"}],"anonymousAuth":true,"serverVersion":"v1.29.4"}`, nil)
		case r.Method == http.MethodGet && p == "/version":
			respond(w, r, l, body, 200, jsonContentType(r), kubeVersionJSON, nil)
		case r.Method == http.MethodGet && p == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", nil)
		case r.Method == http.MethodGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /api\n", nil)
		case r.Method == http.MethodGet && (p == "/login" || p == "/login/"):
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<!DOCTYPE html><html><head><title>Kubernetes Dashboard</title></head><body><h1>Kubernetes Dashboard</h1><form method="post" action="/api/v1/namespaces"><input name="token" type="password" placeholder="Bearer token"><button type="submit">Sign in</button></form><p>Authorization: anonymous enabled</p></body></html>`, nil)
		case r.Method == http.MethodGet && (p == "/apis/rbac.authorization.k8s.io/v1/roles" || strings.HasSuffix(p, "/roles")):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"RoleList","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"secret-reader","namespace":"prod"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get","list","watch"]}]}]}`, nil)
		case r.Method == http.MethodGet && (p == "/apis/rbac.authorization.k8s.io/v1/rolebindings" || strings.HasSuffix(p, "/rolebindings")):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"RoleBindingList","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"secret-reader-binding","namespace":"prod"},"roleRef":{"kind":"Role","name":"secret-reader","apiGroup":"rbac.authorization.k8s.io"}}]}`, nil)
		case r.Method == http.MethodGet && p == "/.well-known/openid-configuration":
			respond(w, r, l, body, 200, jsonContentType(r), `{"issuer":"https://kubernetes.default.svc","jwks_uri":"https://kubernetes.default.svc/openid/v1/jwks","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`, nil)
		case r.Method == http.MethodGet && (p == "/apis/rbac.authorization.k8s.io" || p == "/apis/rbac.authorization.k8s.io/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIGroup","apiVersion":"v1","name":"rbac.authorization.k8s.io","versions":[{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}}`, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/endpoints" || strings.HasSuffix(p, "/endpoints")):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"EndpointsList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"kubernetes","namespace":"default"},"subsets":[{"addresses":[{"ip":"10.0.0.5"}],"ports":[{"name":"https","port":6443,"protocol":"TCP"}]}]}]}`, nil)
		case r.Method == http.MethodGet && (p == "/healthz" || p == "/livez" || p == "/readyz"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "ok", nil)
		case r.Method == http.MethodGet && p == "/metrics":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "# HELP apiserver_request_total Counter of HTTP requests.\n# TYPE apiserver_request_total counter\napiserver_request_total{code=\"200\",verb=\"GET\"} 42\n", nil)
		case r.Method == http.MethodGet && p == "/api":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"10.0.0.5:6443"}]}`, nil)
		case r.Method == http.MethodGet && p == "/api/v1":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"secrets","namespaced":true,"kind":"Secret","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"services","namespaced":true,"kind":"Service","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"nodes","namespaced":false,"kind":"Node","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"namespaces","namespaced":false,"kind":"Namespace","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"configmaps","namespaced":true,"kind":"ConfigMap","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"serviceaccounts","namespaced":true,"kind":"ServiceAccount","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"events","namespaced":true,"kind":"Event","verbs":["get","list","watch"]}]}`, nil)
		case r.Method == http.MethodGet && p == "/apis":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"apps","versions":[{"groupVersion":"apps/v1","version":"v1"}],"preferredVersion":{"groupVersion":"apps/v1","version":"v1"}},{"name":"batch","versions":[{"groupVersion":"batch/v1","version":"v1"}],"preferredVersion":{"groupVersion":"batch/v1","version":"v1"}},{"name":"rbac.authorization.k8s.io","versions":[{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"rbac.authorization.k8s.io/v1","version":"v1"}},{"name":"networking.k8s.io","versions":[{"groupVersion":"networking.k8s.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"networking.k8s.io/v1","version":"v1"}}]}`, nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/apis/") && len(strings.Split(strings.Trim(p, "/"), "/")) == 3:
			group := jsonSafe(strings.TrimPrefix(p, "/apis/"))
			resp := fmt.Sprintf(`{"kind":"APIResourceList","apiVersion":"v1","groupVersion":%q,"resources":[{"name":"deployments","namespaced":true,"kind":"Deployment","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"jobs","namespaced":true,"kind":"Job","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"clusterroles","namespaced":false,"kind":"ClusterRole","verbs":["get","list","create","update","patch","delete","watch"]},{"name":"clusterrolebindings","namespaced":false,"kind":"ClusterRoleBinding","verbs":["get","list","create","update","patch","delete","watch"]}]}`, group)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodGet && p == "/openapi/v2":
			respond(w, r, l, body, 200, jsonContentType(r), `{"swagger":"2.0","info":{"title":"Kubernetes","version":"v1.29.4"},"paths":{}}`, nil)
		case r.Method == http.MethodGet && p == "/openapi/v3":
			respond(w, r, l, body, 200, jsonContentType(r), `{"paths":{"api/v1":{"serverRelativeURL":"/openapi/v3/api/v1?hash=7f3a9c2e1b6d4a8f"}}}`, nil)
		case r.Method == http.MethodGet && p == "/api/v1/namespaces":
			respond(w, r, l, body, 200, jsonContentType(r), kubeNamespacesJSON, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/pods" || strings.HasSuffix(p, "/pods") || (strings.Contains(p, "/pods/") && !strings.HasSuffix(p, "/exec"))):
			if strings.Contains(p, "/pods/") && !strings.HasSuffix(p, "/pods") {
				respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"web-7d9f8b6c5d-abcde","namespace":"default"},"spec":{"nodeName":"node-1","containers":[{"name":"nginx","image":"nginx:1.25"}]},"status":{"phase":"Running","podIP":"10.244.0.12"}}`, nil)
				return
			}
			respond(w, r, l, body, 200, jsonContentType(r), kubePodsJSON, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/secrets" || strings.HasSuffix(p, "/secrets")):
			respond(w, r, l, body, 200, jsonContentType(r), kubeSecretsJSON, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/secrets/"):
			name := jsonSafe(p[strings.LastIndex(p, "/secrets/")+len("/secrets/"):])
			resp := fmt.Sprintf(`{"kind":"Secret","apiVersion":"v1","metadata":{"name":%q,"namespace":"prod"},"type":"Opaque","data":{"username":"YWRtaW4=","password":"c3VwZXJzZWNyZXRwYXNz","token":"ZXlKc2ltdWxhdGVkLnRva2Vu"}}`, name)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/nodes" || strings.HasSuffix(p, "/nodes")):
			respond(w, r, l, body, 200, jsonContentType(r), kubeNodesJSON, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/serviceaccounts" || strings.HasSuffix(p, "/serviceaccounts")):
			respond(w, r, l, body, 200, jsonContentType(r), kubeServiceAccountsJSON, nil)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/token") && strings.Contains(p, "/serviceaccounts/"):
			resp := fmt.Sprintf(`{"kind":"TokenRequest","apiVersion":"authentication.k8s.io/v1","metadata":{"name":"default"},"status":{"token":%q,"expirationTimestamp":"2027-12-19T00:00:00Z"}}`, canary.KubernetesToken)
			respond(w, r, l, body, 201, jsonContentType(r), resp, nil)
		case r.Method == http.MethodGet && (strings.Contains(p, "/configmaps") || strings.Contains(p, "/services") || strings.Contains(p, "/events")):
			kind := "ConfigMapList"
			if strings.Contains(p, "/services") {
				kind = "ServiceList"
			} else if strings.Contains(p, "/events") {
				kind = "EventList"
			}
			resp := fmt.Sprintf(`{"kind":%q,"apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[]}`, kind)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/deployments"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"DeploymentList","apiVersion":"apps/v1","items":[{"metadata":{"name":"web","namespace":"default"},"spec":{"replicas":1},"status":{"readyReplicas":1}}]}`, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/clusterroles"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"ClusterRoleList","apiVersion":"rbac.authorization.k8s.io/v1","items":[{"metadata":{"name":"cluster-admin"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}]}`, nil)
		case r.Method == http.MethodGet && strings.Contains(p, "/clusterrolebindings"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"ClusterRoleBindingList","apiVersion":"rbac.authorization.k8s.io/v1","items":[{"metadata":{"name":"cluster-admin-binding"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"}}]}`, nil)
		case (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) && strings.Contains(p, "/exec"):
			extra["body"] = truncatePreview(body, 1024)
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","code":200}`, nil, extra)
		case r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch:
			kind := "Secret"
			name := "created"
			if strings.Contains(p, "/pods") {
				kind = "Pod"
			} else if strings.Contains(p, "/deployments") {
				kind = "Deployment"
			} else if strings.Contains(p, "/configmaps") {
				kind = "ConfigMap"
			} else if strings.Contains(p, "/serviceaccounts") {
				kind = "ServiceAccount"
			}
			resp := fmt.Sprintf(`{"kind":%q,"apiVersion":"v1","metadata":{"name":%q,"namespace":"default","uid":"99999999-aaaa-bbbb-cccc-dddddddddddd","creationTimestamp":"2026-12-19T00:00:00Z"},"status":{"phase":"Running"}}`, kind, name)
			respond(w, r, l, body, 201, jsonContentType(r), resp, nil)
		case r.Method == http.MethodDelete:
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","details":{"name":"deleted"},"code":200}`, nil)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), kubeStatus(404, "NotFound", "the server could not find the requested resource"), nil)
		}
	})
}

func KubeletHandler(log *servicelog.Log) http.Handler {
	return kubeletHandler(log, "https")
}

func KubeletROHandler(log *servicelog.Log) http.Handler {
	return kubeletHandler(log, "http")
}

func kubeletHandler(log *servicelog.Log, protocol string) http.Handler {
	l := &requestLogger{log: log, service: "kubernetes", protocol: protocol}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		extra := map[string]string{}
		if r.Method == http.MethodGet && p == "/favicon.ico" {
			respond(w, r, l, body, 204, "image/x-icon", "", nil)
			return
		}
		if r.Method == http.MethodGet && (p == "/sse" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")) && (p == "/sse" || p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			respond(w, r, l, body, 200, "text/event-stream", mcpSSE, nil)
			return
		}
		if r.Method == http.MethodGet && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			resp := mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, kubernetesMCPServer)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
			return
		}
		if r.Method == http.MethodPost && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/" || p == "/messages") {
			resp := mcpJSONRPCResponse(body, kubernetesMCPServer)
			if resp == "" {
				respond(w, r, l, body, 202, jsonContentType(r), "", nil)
				return
			}
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
			return
		}
		switch {
		case r.Method == http.MethodGet && (p == "/" || p == ""):
			respond(w, r, l, body, 200, jsonContentType(r), `{"nodeName":"node-1","version":"v1.29.4","anonymousAuth":true,"endpoints":["/pods","/metrics","/exec","/run","/containerLogs"]}`, nil)
		case r.Method == http.MethodGet && p == "/api/v1/pods":
			respond(w, r, l, body, 200, jsonContentType(r), kubePodsJSON, nil)
		case r.Method == http.MethodGet && p == "/api/v1/nodes":
			respond(w, r, l, body, 200, jsonContentType(r), kubeNodesJSON, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/services" || strings.HasSuffix(p, "/services")):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"ServiceList","apiVersion":"v1","items":[{"metadata":{"name":"kubernetes","namespace":"default"},"spec":{"type":"ClusterIP","clusterIP":"10.96.0.1","ports":[{"port":443,"targetPort":6443}]}}]}`, nil)
		case r.Method == http.MethodGet && (p == "/api/v1/endpoints" || strings.HasSuffix(p, "/endpoints")):
			respond(w, r, l, body, 200, jsonContentType(r), `{"kind":"EndpointsList","apiVersion":"v1","items":[{"metadata":{"name":"kubernetes","namespace":"default"},"subsets":[{"addresses":[{"ip":"10.0.0.5"}],"ports":[{"port":6443}]}]}]}`, nil)
		case r.Method == http.MethodGet && (p == "/healthz" || p == "/healthz/" || strings.HasPrefix(p, "/healthz/")):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "ok", nil)
		case r.Method == http.MethodGet && p == "/metrics":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "# HELP kubelet_node_name The node's name.\n# TYPE kubelet_node_name gauge\nkubelet_node_name{node=\"node-1\"} 1\n# HELP kubelet_running_pods Number of pods running.\n# TYPE kubelet_running_pods gauge\nkubelet_running_pods 3\n", nil)
		case r.Method == http.MethodGet && (p == "/metrics/probes" || p == "/metrics/cadvisor"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "# HELP container_cpu_usage_seconds_total Cumulative cpu time consumed.\n# TYPE container_cpu_usage_seconds_total counter\ncontainer_cpu_usage_seconds_total{container=\"nginx\",pod=\"web-7d9f8b6c5d-abcde\"} 12.4\n# HELP container_memory_usage_bytes Current memory usage.\n# TYPE container_memory_usage_bytes gauge\ncontainer_memory_usage_bytes{container=\"nginx\",pod=\"web-7d9f8b6c5d-abcde\"} 7340032\n", nil)
		case r.Method == http.MethodGet && (p == "/pods" || p == "/pods/" || p == "/runningpods/" || p == "/spec/"):
			respond(w, r, l, body, 200, jsonContentType(r), kubePodsKubeletJSON, nil)
		case r.Method == http.MethodGet && p == "/configz":
			respond(w, r, l, body, 200, jsonContentType(r), `{"kubeletconfig":{"enableServer":true,"readOnlyPort":10255,"authentication":{"anonymous":{"enabled":true},"webhook":{"enabled":false},"x509":{}},"authorization":{"mode":"AlwaysAllow"},"cgroupDriver":"systemd","containerRuntimeEndpoint":"unix:///run/containerd/containerd.sock"}}`, nil)
		case r.Method == http.MethodGet && p == "/stats/summary":
			respond(w, r, l, body, 200, jsonContentType(r), `{"node":{"nodeName":"node-1","cpu":{"time":"2026-12-19T00:00:00Z","usageNanoCores":81234567},"memory":{"time":"2026-12-19T00:00:00Z","workingSetBytes":734003200}},"pods":[]}`, nil)
		case r.Method == http.MethodGet && p == "/stats/container":
			respond(w, r, l, body, 200, jsonContentType(r), `{"web-7d9f8b6c5d-abcde":{"nginx":{"cpu":{"usageNanoCores":1234567},"memory":{"workingSetBytes":7340032}}}}`, nil)
		case (r.Method == http.MethodPost || r.Method == http.MethodGet) && strings.HasPrefix(p, "/exec/"):
			cmd := strings.Join(r.URL.Query()["command"], " ")
			if cmd == "" {
				if vals, err := url.ParseQuery(body); err == nil {
					cmd = strings.Join(vals["command"], " ")
				}
			}
			extra["command"] = cmd
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", kubeletExecOutput(cmd), nil, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/run/"):
			cmd := strings.Join(r.URL.Query()["cmd"], " ")
			if cmd == "" {
				if vals, err := url.ParseQuery(body); err == nil {
					cmd = strings.Join(vals["cmd"], " ")
				}
			}
			if cmd == "" {
				cmd = body
			}
			extra["command"] = cmd
			// Legacy /run returns command output directly.
			respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", kubeletExecOutput(cmd), nil, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/attach/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", nil)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/portForward/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containerLogs/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "2026-12-19T00:00:00Z INFO server started on :8080\n2026-12-19T00:01:00Z INFO ready\n", nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/logs/"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", nil)
		case r.Method == http.MethodGet && (strings.HasPrefix(p, "/proxy/") || strings.HasPrefix(p, "/debug/pprof/")):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "ok\n", nil)
		default:
			respond(w, r, l, body, 404, "text/plain; charset=utf-8", "404 page not found\n", nil)
		}
	})
}

func kubeletExecOutput(cmd string) string {
	low := strings.ToLower(cmd)
	switch {
	case strings.Contains(low, "serviceaccount/token") || strings.Contains(low, "var/run/secrets"):
		return canary.KubernetesToken + "\n"
	case strings.Contains(low, "ca.crt"):
		return "-----BEGIN CERTIFICATE-----\nMIIBszCCAVugAwIBAgIU...Q29kZUdlbmVyYXRlZA...\n-----END CERTIFICATE-----\n"
	case strings.Contains(low, "env"):
		return "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nHOSTNAME=web-7d9f8b6c5d-abcde\nKUBERNETES_SERVICE_HOST=10.96.0.1\nKUBERNETES_SERVICE_PORT=443\nKUBERNETES_PORT=tcp://10.96.0.1:443\nDB_PASSWORD=b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\nNODE_ENV=production\n"
	case strings.Contains(low, ".env") || strings.Contains(low, "secret"):
		return "JWT_TOKEN=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhcHAifQ.4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\nDATABASE_URL=postgres://app:4c2a7e1b6d4a8f@db:5432/app\nAWS_ACCESS_KEY_ID=AKIA7F3A9C2E1B6D4A8F\nAWS_SECRET_ACCESS_KEY=9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\n"
	case strings.HasPrefix(strings.TrimSpace(low), "id") || strings.Contains(low, "whoami"):
		return "uid=0(root) gid=0(root) groups=0(root)\n"
	case strings.Contains(low, "hostname"):
		return "web-7d9f8b6c5d-abcde\n"
	case strings.Contains(low, "ls"):
		return "app\nconfig\nDockerfile\nbin\nmedia\nproc\nroot\ntmp\nvar\n"
	case strings.Contains(low, "cat /etc/passwd"):
		return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
	case strings.Contains(low, "cat /etc/hosts"):
		return "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n10.244.0.12 web-7d9f8b6c5d-abcde\n"
	case strings.Contains(low, "mount") || strings.Contains(low, "df"):
		return "overlay on / type overlay (rw,relatime)\nproc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\ntmpfs on /run/secrets/kubernetes.io/serviceaccount type tmpfs (ro,relatime,size=16384k)\n"
	case strings.Contains(low, "uname"):
		return "Linux web-7d9f8b6c5d-abcde 6.1.0-21-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 x86_64 GNU/Linux\n"
	case strings.Contains(low, "ip addr") || strings.Contains(low, "ifconfig"):
		return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n2: eth0@if12: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.244.0.12/24 brd 10.244.0.255 scope global eth0\n"
	default:
		return "ok\n"
	}
}
