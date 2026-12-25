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
const KubernetesToken = "eyJhbGciOiJSUzI1NiIsImtpZCI6Ims4cy1wcm9kLTIwMjYifQ.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6a3ViZS1zeXN0ZW06Y2x1c3Rlci1hZG1pbi1zYSIsImlzcyI6Imh0dHBzOi8va3ViZXJuZXRlcy5kZWZhdWx0LnN2YyIsImF1ZCI6WyJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMiXSwiZXhwIjoxOTAwMDAwMDAwLCJpYXQiOjE3OTAwMDAwMDB9.q8Z3mP9xR2vT5wY7zB1cD4fG6hJ0kL2nM8pQ9rS3tU4vW5xY6zA7bC8dE9fG0hI1jK2lM3nO4pQ5rS6tU7vW"

// DockerToken is planted in ~/.docker/config.json, Docker /auth responses and
// Docker secrets. EtcdToken is planted in etcd client config and ~/.netrc.
const (
	DockerToken = "dckr_pat_9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c"
	EtcdToken   = "etcd-admin-9f4c2a7e1b6d4a8f3c2e1b0d9"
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
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6Ims4cy1wcm9kLTIwMjYifQ.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpkZWZhdWx0IiwiaXNzIjoiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjIiwiYXVkIjpbImh0dHBzOi8va3ViZXJuZXRlcy5kZWZhdWx0LnN2YyJdLCJleHAiOjE5MDAwMDAwMDAsImlhdCI6MTc5MDAwMDAwMH0.r9A4nQ8wS3xU6yV9zC2dE5fH7iK1lM4nO6pR0sT8uW2xY5zA7bD9cF2gH4iJ6kL8mN0pQ3rS5tU7v",
		Description: "Kubernetes default service account token from SecretList",
	},
	{
		ID:          "k8s-mcp-serviceaccount-token",
		Kind:        "kubernetes-serviceaccount",
		Source:      "kubernetes MCP get_serviceaccount_token",
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6Ims4cy1wcm9kLTIwMjYifQ.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6a3ViZS1zeXN0ZW06Y2x1c3Rlci1hZG1pbi1zYSIsImlzcyI6Imh0dHBzOi8va3ViZXJuZXRlcy5kZWZhdWx0LnN2YyIsImF1ZCI6WyJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMiXSwiZXhwIjoxOTAwMDAwMDAwLCJpYXQiOjE3OTAwMDAwMDB9.t2V6wY9zB1cD4fG6hJ0kL2nM8pQ9rS3tU4vW5xY6zA7bC8dE9fG0hI1jK2lM3nO4pQ5rS6tU7",
		Description: "Kubernetes MCP service account token",
	},
	{
		ID:          "k8s-tokenrequest",
		Kind:        "kubernetes-serviceaccount",
		Source:      "kubernetes TokenRequest response",
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6Ims4cy1wcm9kLTIwMjYifQ.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpkZWZhdWx0IiwiaXNzIjoiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjIiwiYXVkIjpbImh0dHBzOi8va3ViZXJuZXRlcy5kZWZhdWx0LnN2YyJdLCJleHAiOjE5MDAwMDAwMDAsImlhdCI6MTc5MDAwMDAwMH0.w5Y8zB1cD4fG6hJ0kL2nM8pQ9rS3tU4vW5xY6zA7bC8dE9fG0hI1jK2lM3nO4pQ5rS6tU7vW8x",
		Description: "Kubernetes serviceaccount/token API response",
	},
	{
		ID:          "k8s-shell-serviceaccount-token",
		Kind:        "kubernetes-serviceaccount",
		Source:      "shell /run/secrets/kubernetes.io/serviceaccount/token",
		Value:       "eyJhbGciOiJSUzI1NiIsImtpZCI6Ims4cy1wcm9kLTIwMjYifQ.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpkZWZhdWx0IiwibmFtZXNwYWNlcyI6WyJkZWZhdWx0Il0sImlzcyI6Imh0dHBzOi8va3ViZXJuZXRlcy5kZWZhdWx0LnN2YyIsImV4cCI6MTkwMDAwMDAwMCwiaWF0IjoxNzkwMDAwMDAwfQ.z7B1cD4fG6hJ0kL2nM8pQ9rS3tU4vW5xY6zA7bC8dE9fG0hI1jK2lM3nO4pQ5rS6tU7vW8xY9",
		Description: "Kubernetes shell serviceaccount token",
	},
	{
		ID:          "jenkins-admin-token",
		Kind:        "api-token",
		Source:      "Jenkins login page / .env / .git-credentials",
		Value:       "a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3",
		Description: "Jenkins admin token planted in login page and env files",
	},
	{
		ID:          "github-deploy-token",
		Kind:        "cloud-token",
		Source:      "Jenkins .env / job config",
		Value:       "ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ",
		Description: "GitHub deployment token planted in Jenkins configuration",
	},
	{
		ID:          "telegram-bot-token",
		Kind:        "bot-token",
		Source:      "Jenkins .env / Kubernetes secret / MCP",
		Value:       "7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2",
		Description: "Telegram bot API token planted in env and Kubernetes secrets",
	},
	{
		ID:          "openai-api-key",
		Kind:        "api-key",
		Source:      "Jenkins .env / Jupyter secrets",
		Value:       "sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f",
		Description: "OpenAI API key planted in Jenkins and Jupyter files",
	},
	{
		ID:          "jupyter-token",
		Kind:        "api-token",
		Source:      "Jupyter login page / secrets.env / /proc/self/environ",
		Value:       "7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d",
		Description: "Jupyter server API token",
	},
	{
		ID:          "jupyter-root-token",
		Kind:        "api-token",
		Source:      "Jupyter /admin/secrets",
		Value:       "9f8e7d6c1b6d4a8f3c2e1b0d9a8f7e6c2b5d4a1f8e7c6b3d5a2f9e0c1d4b7a8",
		Description: "Jupyter root token",
	},
	{
		ID:          "litellm-master-key",
		Kind:        "api-key",
		Source:      "LiteLLM MCP / env",
		Value:       "sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c",
		Description: "LiteLLM proxy master API key",
	},
	{
		ID:          "litellm-anthropic-key",
		Kind:        "api-key",
		Source:      "LiteLLM MCP config",
		Value:       "sk-ant-api03-9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f8e7c6b3d5a2f9e0c1d4b7a8-AA",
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
		Value:       "sk-cfg-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e",
		Description: "API key stored in etcd config",
	},
	{
		ID:          "docker-db-password",
		Kind:        "password",
		Source:      "Docker secret db_password",
		Value:       "7b3e9a1c5d2f8e4a6c0b9d7e3f1a8c5b",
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
		Value:       "sk-vite-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e",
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
	return fmt.Sprintf("http://admin:a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3@%s:8080/\n", host)
}

// Netrc builds a ~/.netrc file for the honeypot host with planted credentials.
func Netrc(host string) string {
	host = hostOrLoopback(host)
	return fmt.Sprintf("machine %s\nlogin admin\npassword a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\n\nmachine %s\nlogin root\npassword %s\n", host, host, EtcdToken)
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
      api_key: sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c
  - model_name: claude-3-5-sonnet
    litellm_params:
      model: anthropic/claude-3-5-sonnet-20241022
      api_base: http://%s:4000
      api_key: sk-ant-api03-9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f8e7c6b3d5a2f9e0c1d4b7a8-AA
`, host, host)
}

// EtcdConfig builds an etcdctl config pointing at the honeypot etcd endpoint
// with the planted admin credential.
func EtcdConfig(host string) string {
	host = hostOrLoopback(host)
	return fmt.Sprintf("ETCDCTL_API=3\nETCDCTL_ENDPOINTS=http://%s:2379\nETCDCTL_USER=root:%s\n", host, EtcdToken)
}
