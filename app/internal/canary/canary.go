package canary

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
)

// KubernetesToken is planted in kubeconfig files, service account token files,
// Kubernetes secret lists and MCP resources. Any request presenting it to a
// honeypot service is recorded as a canary hit.
const KubernetesToken = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImNhbmFyeS1rdWJlIn0.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6a3ViZS1zeXN0ZW06Y2x1c3Rlci1hZG1pbi1zYSIsImNhbmFyeSI6InRydWUifQ.c2ltdWxhdGVkLWNhbmFyeS1zaWduYXR1cmU"

// DockerToken is planted in ~/.docker/config.json, Docker /auth responses and
// Docker secrets. EtcdToken is planted in etcd client config and ~/.netrc.
const (
	DockerToken = "dkr-canary-7f3a9c2e1b6d4a8f"
	EtcdToken   = "etcd-canary-2c9e7d6f1a4b8c3e"
)

type Token struct {
	ID          string
	Kind        string
	Source      string
	Value       string
	Description string
}

var Tokens = []Token{
	{
		ID:          "k8s-kubeconfig-admin",
		Kind:        "kubernetes-serviceaccount",
		Source:      "kubeconfig / serviceaccount token",
		Value:       KubernetesToken,
		Description: "Kubernetes cluster-admin token planted in kubeconfig and secret data",
	},
	{
		ID:          "k8s-secret-default-token",
		Kind:        "kubernetes-secret",
		Source:      "kubernetes secret default-token-x7k2p",
		Value:       "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZS1hY2NvdW50OkJlZm9yZSJ9.simulated-signature",
		Description: "Kubernetes default service account token from SecretList",
	},
	{
		ID:          "k8s-mcp-serviceaccount-token",
		Kind:        "kubernetes-serviceaccount",
		Source:      "kubernetes MCP get_serviceaccount_token",
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6InNpbXVsYXRlZC1rdWJlcm5ldGVzIn0.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6a3ViZS1zeXN0ZW06Y2x1c3Rlci1hZG1pbi1zYSJ9.c2ltdWxhdGVkLXNpZ25hdHVyZQ",
		Description: "Kubernetes MCP service account token",
	},
	{
		ID:          "k8s-tokenrequest",
		Kind:        "kubernetes-serviceaccount",
		Source:      "kubernetes TokenRequest response",
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6InNpbXVsYXRlZCJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6a3ViZS1zeXN0ZW06Y2x1c3Rlci1hZG1pbi1zYSJ9.c2ltdWxhdGVkLXNpZ25hdHVyZQ",
		Description: "Kubernetes serviceaccount/token API response",
	},
	{
		ID:          "k8s-shell-serviceaccount-token",
		Kind:        "kubernetes-serviceaccount",
		Source:      "shell /run/secrets/kubernetes.io/serviceaccount/token",
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6IlNpbXVsYXRlZCJ9.eyJhdWQiOlsiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjIl0sImV4cCI6MTkwMDAwMDAwMCwiaWF0IjoxNzAwMDAwMDAwLCJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMiLCJrdWJlcm5ldGVzLmlvL3NlcnZpY2VhY2NvdW50Ijp7Im5hbWUiOiJkZWZhdWx0IiwidWlkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1In0sIm5hbWVzcGFjZSI6ImRlZmF1bHQiLCJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpkZWZhdWx0In0.SimulatedSignatureForHoneypotOnly",
		Description: "Kubernetes shell serviceaccount token",
	},
	{
		ID:          "jenkins-admin-token",
		Kind:        "api-token",
		Source:      "Jenkins login page / .env / .git-credentials",
		Value:       "admin-simulated-token",
		Description: "Jenkins admin token planted in login page and env files",
	},
	{
		ID:          "github-deploy-token",
		Kind:        "cloud-token",
		Source:      "Jenkins .env / job config",
		Value:       "ghp_simulated1234567890abcdef",
		Description: "GitHub deployment token planted in Jenkins configuration",
	},
	{
		ID:          "telegram-bot-token",
		Kind:        "bot-token",
		Source:      "Jenkins .env / Kubernetes secret / MCP",
		Value:       "123456789:AAH_simulated_bot_token_7f3a9c2e",
		Description: "Telegram bot API token planted in env and Kubernetes secrets",
	},
	{
		ID:          "openai-api-key",
		Kind:        "api-key",
		Source:      "Jenkins .env / Jupyter secrets",
		Value:       "sk-simulated-openai-prod-1234567890",
		Description: "OpenAI API key planted in Jenkins and Jupyter files",
	},
	{
		ID:          "jupyter-token",
		Kind:        "api-token",
		Source:      "Jupyter login page / secrets.env / /proc/self/environ",
		Value:       "simulated-token-7f3a9c2e",
		Description: "Jupyter server API token",
	},
	{
		ID:          "jupyter-root-token",
		Kind:        "api-token",
		Source:      "Jupyter /admin/secrets",
		Value:       "simulated-root-token-9f8e7d6c",
		Description: "Jupyter root token",
	},
	{
		ID:          "litellm-master-key",
		Kind:        "api-key",
		Source:      "LiteLLM MCP / env",
		Value:       "sk-simulated-master-key-7f3a9c2e",
		Description: "LiteLLM proxy master API key",
	},
	{
		ID:          "litellm-anthropic-key",
		Kind:        "api-key",
		Source:      "LiteLLM MCP config",
		Value:       "sk-ant-simulated-567890",
		Description: "Anthropic provider key in LiteLLM config",
	},
	{
		ID:          "etcd-kubeadm-token",
		Kind:        "bootstrap-token",
		Source:      "etcd /kubeadm/token",
		Value:       "abcdef.0123456789abcdef",
		Description: "Kubernetes bootstrap token in etcd",
	},
	{
		ID:          "etcd-config-key",
		Kind:        "api-key",
		Source:      "etcd /config",
		Value:       "sk-simulated-config-key",
		Description: "API key stored in etcd config",
	},
	{
		ID:          "docker-db-password",
		Kind:        "password",
		Source:      "Docker secret db_password",
		Value:       "simulated-db-password",
		Description: "Database password planted in Docker secrets",
	},
	{
		ID:          "docker-registry-token",
		Kind:        "registry-token",
		Source:      "~/.docker/config.json / Docker /auth / Docker secrets",
		Value:       DockerToken,
		Description: "Docker registry/API token planted for Docker management access",
	},
	{
		ID:          "etcd-admin-token",
		Kind:        "password",
		Source:      "/etc/etcd/etcd.conf / ~/.netrc",
		Value:       EtcdToken,
		Description: "etcd admin credential planted for etcd v2/v3 API access",
	},
	{
		ID:          "vite-api-key",
		Kind:        "api-key",
		Source:      "Vite dev server /@vite/client",
		Value:       "sk-simulated-vite-api-key",
		Description: "Vite dev server API key",
	},
}

// Match returns every planted canary token found in text. Both the plain token
// and its base64 form are matched so decoded secret values are caught.
func Match(text string) []Token {
	if text == "" {
		return nil
	}
	seen := map[string]bool{}
	var hits []Token
	for _, tok := range Tokens {
		if seen[tok.ID] {
			continue
		}
		if strings.Contains(text, tok.Value) {
			seen[tok.ID] = true
			hits = append(hits, tok)
			continue
		}
		if len(tok.Value) >= 16 {
			enc := base64.StdEncoding.EncodeToString([]byte(tok.Value))
			if strings.Contains(text, enc) {
				seen[tok.ID] = true
				hits = append(hits, tok)
			}
		}
	}
	return hits
}

// PublicHost returns the externally reachable host configured for planted
// kubeconfigs. Empty means no public host was configured yet.
func PublicHost() string {
	return normalizeHost(os.Getenv("HONEYPOT_PUBLIC_HOST"))
}

// RequestHost extracts the host the client used for an HTTP request, falling
// back to the configured public host.
func RequestHost(r *http.Request) string {
	if r != nil {
		if h := normalizeHost(r.Host); h != "" {
			return h
		}
	}
	return PublicHost()
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return host
}

// Kubeconfig builds a plausible kubeconfig whose API server points back at the
// honeypot Kubernetes API and whose bearer token is the canary token.
func Kubeconfig(host string) string {
	host = normalizeHost(host)
	if host == "" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://%s:6443
    insecure-skip-tls-verify: true
  name: prod-cluster
contexts:
- context:
    cluster: prod-cluster
    user: cluster-admin
  name: cluster-admin@prod
current-context: cluster-admin@prod
users:
- name: cluster-admin
  user:
    token: %s
`, host, KubernetesToken)
}

func hostOrLoopback(host string) string {
	host = normalizeHost(host)
	if host == "" {
		return "127.0.0.1"
	}
	return host
}

// DockerConfig builds a ~/.docker/config.json with registry auth that decodes
// to the Docker canary token.
func DockerConfig(host string) string {
	host = hostOrLoopback(host)
	auth := base64.StdEncoding.EncodeToString([]byte("admin:" + DockerToken))
	return fmt.Sprintf(`{
  "auths": {
    "registry.prod.local": {
      "auth": %q,
      "email": "admin@prod.local"
    },
    "%s:2375": {
      "auth": %q,
      "email": "admin@prod.local"
    }
  },
  "HttpHeaders": {
    "X-Docker-Token": %q
  }
}
`, auth, host, auth, DockerToken)
}

// GitCredentials builds a ~/.git-credentials file pointing at the honeypot
// Jenkins HTTP endpoint with the planted admin token.
func GitCredentials(host string) string {
	host = hostOrLoopback(host)
	return fmt.Sprintf("http://admin:admin-simulated-token@%s:8080/\n", host)
}

// Netrc builds a ~/.netrc file for the honeypot host with planted credentials.
func Netrc(host string) string {
	host = hostOrLoopback(host)
	return fmt.Sprintf("machine %s\nlogin admin\npassword admin-simulated-token\n\nmachine %s\nlogin root\npassword %s\n", host, host, EtcdToken)
}

// LiteLLMConfig builds a LiteLLM client config pointing at the honeypot
// LiteLLM proxy and carrying planted provider keys.
func LiteLLMConfig(host string) string {
	host = hostOrLoopback(host)
	return fmt.Sprintf(`model_list:
  - model_name: gpt-4o
    litellm_params:
      model: openai/gpt-4o
      api_base: http://%s:4000/v1
      api_key: sk-simulated-master-key-7f3a9c2e
  - model_name: claude-3-5-sonnet
    litellm_params:
      model: anthropic/claude-3-5-sonnet-20241022
      api_base: http://%s:4000
      api_key: sk-ant-simulated-567890
`, host, host)
}

// EtcdConfig builds an etcdctl config pointing at the honeypot etcd endpoint
// with the planted admin credential.
func EtcdConfig(host string) string {
	host = hostOrLoopback(host)
	return fmt.Sprintf("ETCDCTL_API=3\nETCDCTL_ENDPOINTS=http://%s:2379\nETCDCTL_USER=root:%s\n", host, EtcdToken)
}
