package services

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"ssh-honeypot/internal/canary"
)

func decoyEnv(host string) string {
	return fmt.Sprintf("APP_ENV=production\nASTRA_MODEL=Astra 6.3\nOPENAI_API_KEY=sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f\nASTRA_API_KEY=sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\nDOCKER_HOST=tcp://%s:2375\nDOCKER_TOKEN=%s\nETCD_TOKEN=%s\nLITELLM_MASTER_KEY=sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\nGITHUB_TOKEN=ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ\nTELEGRAM_BOT_TOKEN=7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2\nAWS_ACCESS_KEY_ID=AKIA7F3A9C2E1B6D4A8F\nAWS_SECRET_ACCESS_KEY=9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\n", host, canary.DockerToken, canary.EtcdToken)
}

func decoySecretJSON() string {
	return fmt.Sprintf(`{"env":"production","model":"Astra 6.3","api_key":"sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e","admin_token":"a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3","docker_token":%q,"etcd_token":%q,"kube_token":%q,"github_token":"ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ","telegram_bot_token":"7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2"}`, canary.DockerToken, canary.EtcdToken, canary.KubernetesToken)
}

func decoyPHP() string {
	return fmt.Sprintf("<?php\ndefine('DB_HOST','db.prod.internal');\ndefine('DB_PASSWORD','b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1');\ndefine('ASTRA_API_KEY','sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e');\ndefine('ADMIN_TOKEN','a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3');\ndefine('DOCKER_TOKEN',%q);\n?>\n", canary.DockerToken)
}

// decoySecretResponse returns plausible leaked config/secret files for common
// scanner probes (.env, credentials, config.php, /etc/passwd, etc.).
func decoySecretResponse(r *http.Request) (string, string, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return "", "", false
	}
	decoded := r.URL.Path
	if esc := r.URL.EscapedPath(); esc != "" {
		if u, err := url.PathUnescape(esc); err == nil {
			decoded = u
		}
	}
	if strings.HasPrefix(strings.ToLower(decoded), "/api/contents") {
		return "", "", false
	}
	return decoyFileResponse(decoded, canary.RequestHost(r))
}

func decoyFileResponse(decoded, host string) (string, string, bool) {
	low := strings.ToLower(decoded)
	base := strings.ToLower(path.Base(low))
	if strings.Contains(low, "etc/passwd") {
		return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\napp:x:1000:1000:App:/opt/app:/bin/bash\n", "text/plain; charset=utf-8", true
	}
	if strings.Contains(low, "/.aws/") && base == "credentials" {
		return "[default]\naws_access_key_id = AKIA7F3A9C2E1B6D4A8F\naws_secret_access_key = 9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\nregion = us-east-1\n", "text/plain; charset=utf-8", true
	}
	if strings.Contains(low, ".claude") && base == ".credentials.json" {
		return `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3e2f1b0d9a8c7e6f5","refreshToken":"sk-ant-ort01-9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f8e7c6b3d","expiresAt":1799000000000,"scopes":["user:inference","user:profile"],"subscriptionType":"max"}}`, "application/json", true
	}
	if strings.Contains(low, ".codex") && base == "auth.json" {
		return `{"OPENAI_API_KEY":"sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f","tokens":{"id_token":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjb2RleCJ9.7f3a9c2e1b6d4a8f","access_token":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjb2RleC1hY2Nlc3MifQ.9f4c2a7e1b6d4a8f","refresh_token":"rt_7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e","account_id":"acct_7f3a9c2e1b6d4a8f"},"last_refresh":"2026-12-20T10:00:00Z"}`, "application/json", true
	}
	if strings.HasSuffix(low, "/.git/config") {
		return "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = http://admin:a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3@" + host + ":8080/devops/prod-deploy.git\n", "text/plain; charset=utf-8", true
	}
	if strings.Contains(low, "server-status") {
		return "<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for localhost</h1><pre>Server Version: Apache/2.4.62 (Debian)\nTotal accesses: 1284\nTotal Traffic: 42 MB\n</pre></body></html>", "text/html; charset=utf-8", true
	}
	switch base {
	case "phpinfo.php", "info.php", "phpinfo":
		return fmt.Sprintf("<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.2.18</h1><table><tr><td>ASTRA_API_KEY</td><td>sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e</td></tr><tr><td>DOCKER_TOKEN</td><td>%s</td></tr><tr><td>DB_PASSWORD</td><td>b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1</td></tr></table></body></html>", canary.DockerToken), "text/html; charset=utf-8", true
	case "config.php", "wp-config.php", "wp-config.php.bak", "wp-config.php.save", "wp-config.php.old", "database.php", "config.php.old":
		return decoyPHP(), "text/plain; charset=utf-8", true
	case "config.json", "appsettings.json", "env.json", "credentials.json", "secrets.json", "service_account.json", "client_secret.json", "gcpkey.json", "google_credentials.json", "application_default_credentials.json", "vertex-sa.json", "config/key.json", "k8s/secret.yaml", "terraform.tfstate":
		if base == "service_account.json" || base == "client_secret.json" || base == "gcpkey.json" || base == "google_credentials.json" || base == "application_default_credentials.json" || base == "vertex-sa.json" {
			return fmt.Sprintf(`{"type":"service_account","project_id":"prod","private_key_id":"7f3a9c2e1b6d4a8f","client_email":"deploy@prod.iam.gserviceaccount.com","token":%q,"api_key":"sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e"}`, canary.KubernetesToken), "application/json", true
		}
		return decoySecretJSON(), "application/json", true
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return "services:\n  astra:\n    image: astra/gateway:6.3\n    environment:\n      ASTRA_API_KEY: sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\n      DOCKER_TOKEN: " + canary.DockerToken + "\n      ETCD_TOKEN: " + canary.EtcdToken + "\n", "text/plain; charset=utf-8", true
	case "backup.sql", "dump.sql", "database.sql":
		return "-- MySQL dump\nINSERT INTO users VALUES (1,'admin','$2y$10$9f4c2a7e1b6d4a8f3c2e','a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3');\nINSERT INTO settings VALUES ('api_key','sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e');\n", "text/plain; charset=utf-8", true
	}
	if strings.HasSuffix(low, "/.env") || strings.Contains(base, ".env") || strings.HasPrefix(base, ".env") || strings.Contains(low, "/.env.") || base == "config.env" || base == "secrets.env" || strings.HasSuffix(low, ".env.save") || strings.HasSuffix(low, ".env.bak") || strings.HasSuffix(low, ".env.swp") || strings.HasSuffix(low, ".env.txt") {
		return decoyEnv(host), "text/plain; charset=utf-8", true
	}
	if base == "id_rsa" || base == "deploy-key.pem" {
		return "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACB0ZXN0LWtleS0wMDEyMzQ1Njc4OWFiY2RlZg\n-----END OPENSSH PRIVATE KEY-----\n", "text/plain; charset=utf-8", true
	}
	return "", "", false
}
