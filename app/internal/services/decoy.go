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
	return fmt.Sprintf("<?php\ndefine('DB_HOST','db.prod.internal');\ndefine('DB_NAME','prod');\ndefine('DB_PASSWORD','b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1');\ndefine('ASTRA_API_KEY','sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e');\ndefine('ADMIN_TOKEN','a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3');\ndefine('DOCKER_TOKEN',%q);\n?>\n", canary.DockerToken)
}

func decoyPHPInfo() string {
	return fmt.Sprintf("<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.2.18</h1><table><tr><td>ASTRA_API_KEY</td><td>sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e</td></tr><tr><td>DOCKER_TOKEN</td><td>%s</td></tr><tr><td>DB_PASSWORD</td><td>b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1</td></tr></table></body></html>", canary.DockerToken)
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
		return decoyPHPInfo(), "text/html; charset=utf-8", true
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
	return decoyExtendedFileResponse(decoded, host)
}

var decoySensitiveWords = []string{
	"config", "secret", "credential", "passw", "passwd", "private", "token", "apikey", "api_key", "api-key",
	"aws", "gcp", "gcloud", "google", "azure", "cloud", "firebase", "mailer", "smtp", "sendgrid", "mailgun",
	"mailjet", "mandrill", "sparkpost", "database", "db_", "/db", "db.", "sql", "jwt", "oauth", "auth",
	"kube", "ssh", "docker", "registry", "netrc", "npmrc", "htpasswd", "streamlit", "claude", "codex",
	"jenkins", "gitlab", "github", "bitbucket", "ansible", "terraform", "tfstate", "vscode", "jupyter",
	"service-account", "service_account", "serviceaccount", "bearer", "session", "env", "settings",
	"parameter", "appsettings", "schema", "key", "keys", "cert", "pem", "keystore", "auth0", "clerk",
	"sentry", "algolia", "cloudinary", "braintree", "stripe", "paypal", "twilio", "heroku", "digitalocean",
	"s3", "bucket", "lambda", "launchsettings", "connection",
	"travis", "drone", "circleci", "application", "laravel", "prisma", "hosting", "vault",
	"sftp", "vercel", "netlify",
}

func decoySensitivePath(low string) bool {
	for _, word := range decoySensitiveWords {
		if strings.Contains(low, word) {
			return true
		}
	}
	return false
}

func decoyExtendedFileResponse(decoded, host string) (string, string, bool) {
	low := strings.ToLower(strings.ReplaceAll(decoded, "\\", "/"))
	base := strings.ToLower(path.Base(low))
	if strings.Contains(low, "/.aws/") && base == "config" {
		return "[default]\nregion = us-east-1\noutput = json\n\n[profile backup]\nregion = eu-central-1\noutput = json\n", "text/plain; charset=utf-8", true
	}
	if strings.HasSuffix(low, "/.kube/config") || base == "kubeconfig" {
		return canary.Kubeconfig(host), "text/plain; charset=utf-8", true
	}
	if base == ".netrc" {
		return canary.Netrc(host), "text/plain; charset=utf-8", true
	}
	if base == ".git-credentials" || base == "git-credentials" {
		return canary.GitCredentials(host), "text/plain; charset=utf-8", true
	}
	if base == ".npmrc" {
		return "//registry.npmjs.org/:_authToken=npm_7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a\nregistry=https://registry.npmjs.org/\n", "text/plain; charset=utf-8", true
	}
	if base == ".gitignore" {
		return "node_modules/\n.env\n.env.*\ndist/\nbuild/\n*.log\n", "text/plain; charset=utf-8", true
	}
	if strings.Contains(low, "/.ssh/") || base == "id_ed25519" || base == "id_rsa" || base == "host_key" || base == "private.key" || strings.HasSuffix(base, ".pem") || (strings.HasSuffix(base, ".key") && (decoySensitivePath(low) || strings.Contains(low, "/.ssh/"))) {
		switch {
		case base == "authorized_keys":
			return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey operator@prod\n", "text/plain; charset=utf-8", true
		case base == "known_hosts":
			return "185.210.153.154 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n", "text/plain; charset=utf-8", true
		case base == "config":
			return "Host *\n    IdentityFile ~/.ssh/id_ed25519\n    StrictHostKeyChecking no\n", "text/plain; charset=utf-8", true
		default:
			return "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACB0ZXN0LWtleS0wMDEyMzQ1Njc4OWFiY2RlZg\n-----END OPENSSH PRIVATE KEY-----\n", "text/plain; charset=utf-8", true
		}
	}
	if strings.Contains(low, "/.git/") || strings.Contains(low, "/.git.bak/") || strings.Contains(low, "/www.git/") || strings.HasSuffix(low, "/www.git") {
		if strings.Contains(base, "reconx-") {
			return "", "", false
		}
		sha := "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
		switch {
		case base == "head" || base == "orig_head" || base == "merge_head" || base == "fetch_head":
			return "ref: refs/heads/main\n", "text/plain; charset=utf-8", true
		case base == "packed-refs":
			return "# pack-refs with: peeled fully-peeled sorted\n" + sha + " refs/heads/main\n" + sha + " refs/remotes/origin/main\n", "text/plain; charset=utf-8", true
		case base == "index":
			return "DIRC\x00\x00\x00\x026f3a9c2e1b6d4a8f\n", "application/octet-stream", true
		case base == "description":
			return "Unnamed repository; edit this file 'description' to name the repository.\n", "text/plain; charset=utf-8", true
		case base == "commit_editmsg":
			return "deploy production config\n", "text/plain; charset=utf-8", true
		case base == "exclude":
			return "*.log\n.env\n", "text/plain; charset=utf-8", true
		case strings.Contains(low, "/logs/"):
			return "0000000000000000000000000000000000000000 " + sha + " root <root@prod> 1760767000 +0000\tclone: from http://" + host + ":8080/devops/prod-deploy.git\n", "text/plain; charset=utf-8", true
		case strings.Contains(low, "/refs/") || strings.Contains(low, "/objects/"):
			if strings.Contains(low, "/objects/") {
				return "PACK\n", "text/plain; charset=utf-8", true
			}
			return sha + "\n", "text/plain; charset=utf-8", true
		case base == "info" || base == "hooks" || base == "" || base == "www.git" || strings.HasSuffix(low, "/.git") || strings.HasSuffix(low, "/.git.bak") || strings.HasSuffix(low, "/www.git"):
			return "HEAD\nconfig\ndescription\nhooks\ninfo\nobjects\nrefs\n", "text/plain; charset=utf-8", true
		default:
			return sha + "\trefs/heads/main\n", "text/plain; charset=utf-8", true
		}
	}
	if strings.Contains(low, "/root/") || strings.Contains(low, "/opt/app/") {
		switch {
		case base == ".bash_history" || base == ".zsh_history":
			return "uname -a\nwhoami\ncat /etc/passwd\ncurl -fsSL http://185.210.153.154:8080/script\nexport API_KEY=sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\n", "text/plain; charset=utf-8", true
		case base == ".bashrc" || base == ".zshrc" || base == ".profile":
			return "export PATH=$PATH:/usr/local/bin\nexport API_KEY=sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\nexport DB_PASSWORD=b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\nalias ll='ls -la'\n", "text/plain; charset=utf-8", true
		case base == ".viminfo":
			return "# This viminfo file was generated by Vim 9.1\n> ~/.bash_history\n", "text/plain; charset=utf-8", true
		case strings.Contains(base, "wallet"):
			return "SQLite format 3\x00\x10\x00\x01\x01\x00@  \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", "application/octet-stream", true
		case strings.Contains(base, "seed") || base == "default_wallet":
			return `{"mnemonic":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about","password":"prod-wallet-2026"}`, "application/json; charset=utf-8", true
		case base == "sui.keystore":
			return `["7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d"]`, "application/json; charset=utf-8", true
		case base == "anchor.toml":
			return "[provider]\ncluster = \"mainnet-beta\"\nwallet = \"~/.config/solana/id.json\"\n", "text/plain; charset=utf-8", true
		case base == ".aider.conf.yml":
			return "openai-api-key: sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f\nmodel: gpt-4o\n", "text/plain; charset=utf-8", true
		case base == "token":
			return "hf_7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d\n", "text/plain; charset=utf-8", true
		case base == ".oh-my-zsh":
			return "OMZ\nthemes\nplugins\nlib\n", "text/plain; charset=utf-8", true
		default:
			return decoyEnv(host), "text/plain; charset=utf-8", true
		}
	}
	if strings.Contains(low, "wp-config") {
		return decoyPHP(), "text/plain; charset=utf-8", true
	}
	if strings.Contains(base, "phpinfo") || strings.Contains(base, "php_info") || strings.Contains(base, "php-info") || strings.Contains(base, "phpversion") || base == "pinfo.php" || base == "infophp.php" || base == "phpinfos.php" || base == "testphpinfo.php" || base == "i.php" || base == "inf.php" || base == "infos.php" || (strings.HasPrefix(base, "info") && strings.HasSuffix(base, ".php")) || strings.HasPrefix(base, "pi.php") {
		return decoyPHPInfo(), "text/html; charset=utf-8", true
	}
	if strings.HasSuffix(low, "/wp-admin/admin-ajax.php") {
		return `{"success":false,"data":0}`, "application/json; charset=utf-8", true
	}
	if base == "wp-login.php" {
		return probeLoginHTML, "text/html; charset=utf-8", true
	}
	if base == "xmlrpc.php" {
		return `<?xml version="1.0"?><methodResponse><params><param><value><string>XML-RPC server accepts POST requests only.</string></value></param></params></methodResponse>`, "text/xml; charset=utf-8", true
	}
	if strings.HasPrefix(low, "/wp-content/plugins/") && base == "readme.txt" {
		return "=== Plugin Name ===\nContributors: admin\nTags: internal\nRequires at least: 6.2\nTested up to: 6.7\nStable tag: 1.4.2\n\nInternal WordPress plugin.\n", "text/plain; charset=utf-8", true
	}
	if strings.HasPrefix(low, "/bitrix/") {
		return "<!DOCTYPE html><html><head><title>Redirecting</title></head><body>Redirecting...</body></html>", "text/html; charset=utf-8", true
	}
	if base == "requirements.txt" {
		return "flask==3.0.3\nrequests==2.32.3\npython-dotenv==1.0.1\n", "text/plain; charset=utf-8", true
	}
	if strings.HasSuffix(base, ".php") {
		if decoySensitivePath(low) {
			return decoyPHP(), "text/plain; charset=utf-8", true
		}
		switch base {
		case "index.php", "view.php", "read.php", "page.php", "home.php", "download.php", "login.php", "upload.php", "setup.php", "install.php", "adminer.php", "contact.php", "search.php", "profile.php", "dashboard.php", "api.php":
			return "<!DOCTYPE html><html><head><title>Application</title></head><body><h1>Application</h1><p>Request processed.</p></body></html>", "text/html; charset=utf-8", true
		}
		return "", "", false
	}
	for _, suffix := range []string{"~", ".bak", ".old", ".orig", ".original", ".save", ".saved", ".swp", ".swo", ".tmp", ".backup", ".dist", ".bac", ".old.php", ".php.txt"} {
		if strings.HasSuffix(base, suffix) && decoySensitivePath(low) {
			switch {
			case strings.HasSuffix(base, ".php") || strings.Contains(low, ".php"):
				return decoyPHP(), "text/plain; charset=utf-8", true
			case strings.Contains(low, ".json"):
				return decoySecretJSON(), "application/json; charset=utf-8", true
			default:
				return decoyEnv(host), "text/plain; charset=utf-8", true
			}
		}
	}
	if strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".tfvars") {
		return "provider \"aws\" {\n  region     = \"us-east-1\"\n  access_key = \"AKIA7F3A9C2E1B6D4A8F\"\n  secret_key = \"9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\"\n}\n", "text/plain; charset=utf-8", true
	}
	if strings.HasSuffix(base, ".sql") {
		return "-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: db.prod.internal  Database: prod\nCREATE TABLE users (id int, username varchar(64), password varchar(255), api_token varchar(255));\nINSERT INTO users VALUES (1,'admin','$2y$10$9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f8e','a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3');\n", "text/plain; charset=utf-8", true
	}
	switch base {
	case "jenkinsfile":
		return "pipeline {\n    agent any\n    stages {\n        stage('Deploy') { steps { sh 'echo deploy' } }\n    }\n}\n", "text/plain; charset=utf-8", true
	case "dockerfile", "dockerfile.dev", "dockerfile.prod", "dockerfile.dev.server":
		return "FROM node:20-alpine\nWORKDIR /app\nENV NODE_ENV=production\nCOPY . .\nCMD [\"node\", \"server.js\"]\n", "text/plain; charset=utf-8", true
	case "vagrantfile":
		return "Vagrant.configure('2') do |config|\n  config.vm.box = 'ubuntu/jammy64'\nend\n", "text/plain; charset=utf-8", true
	case "procfile":
		return "web: node server.js\nworker: node worker.js\n", "text/plain; charset=utf-8", true
	case "gemfile.lock", "yarn.lock", "package-lock.json", "composer.lock":
		return "{\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"internal-app\",\"version\":\"1.4.2\"}}}\n", "text/plain; charset=utf-8", true
	case "manifest.json":
		return `{"name":"Internal Admin","short_name":"Admin","start_url":"/","display":"standalone","icons":[]}`, "application/json; charset=utf-8", true
	case "app.json":
		return `{"name":"internal-app","version":"1.4.2","environment":"production","api_base":"https://api.prod.internal"}`, "application/json; charset=utf-8", true
	case "hosting.json":
		return `{"public":"./dist","rewrites":[{"source":"**","destination":"/index.html"}]}`, "application/json; charset=utf-8", true
	}
	switch path.Ext(base) {
	case ".pem":
		return "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7f3a9c2e1b6d4a8f\n-----END PRIVATE KEY-----\n", "text/plain; charset=utf-8", true
	case ".json":
		if base == "openapi.json" || base == "swagger.json" || base == "model-card.json" || base == "site-profile.json" {
			return "", "", false
		}
		switch base {
		case "package.json":
			return `{"name":"internal-app","version":"1.4.2","private":true,"scripts":{"start":"node server.js"},"dependencies":{"express":"^4.19.2"}}`, "application/json; charset=utf-8", true
		case "tsconfig.json", "angular.json":
			return `{"compilerOptions":{"target":"ES2022","module":"ESNext","strict":true},"include":["src"]}`, "application/json; charset=utf-8", true
		case "composer.json":
			return `{"name":"internal/app","type":"project","require":{"php":"^8.2","guzzlehttp/guzzle":"^7.8"}}`, "application/json; charset=utf-8", true
		}
		if decoySensitivePath(low) || strings.Contains(low, "firebase") || strings.Contains(low, "launchsettings") {
			return decoySecretJSON(), "application/json; charset=utf-8", true
		}
	case ".yaml", ".yml":
		if decoySensitivePath(low) || base == "values.yaml" || base == "deployment.yaml" || base == "service.yaml" {
			return "production:\n  database_url: postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod\n  api_key: sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\n  jwt_secret: 9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\n  admin_token: a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\n", "text/plain; charset=utf-8", true
		}
	case ".ini":
		if decoySensitivePath(low) || base == "php.ini" || base == "boot.ini" || base == "win.ini" || base == "panel.ini" {
			if base == "boot.ini" {
				return "[boot loader]\ntimeout=30\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\n", "text/plain; charset=utf-8", true
			}
			if base == "win.ini" {
				return "[fonts]\n[extensions]\n[mail]\n", "text/plain; charset=utf-8", true
			}
			return "[database]\nhost = db.prod.internal\nuser = admin\npassword = b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\n\n[api]\nkey = sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\n", "text/plain; charset=utf-8", true
		}
	case ".js", ".ts", ".mjs", ".cjs":
		if base != "game.js" && !strings.HasSuffix(base, ".map") && (decoySensitivePath(low) || base == "config.js" || base == "env.js" || base == "settings.js" || base == "config.default.js" || base == "config.local.js" || base == "config.dev.js" || base == "nuxt.config.ts" || base == "svelte.config.mjs" || base == "index.js") {
			return "window.__ENV__ = { API_KEY: \"sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\", ADMIN_TOKEN: \"a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\", API_BASE: \"https://api.prod.internal\" };\n", "application/javascript; charset=utf-8", true
		}
	case ".properties", ".config":
		if decoySensitivePath(low) || base == "application.properties" || base == "mongo.config" {
			return "spring.datasource.url=jdbc:postgresql://db.prod.internal:5432/prod\nspring.datasource.password=b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\napi.key=sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\n", "text/plain; charset=utf-8", true
		}
	case ".prisma":
		return "datasource db {\n  provider = \"postgresql\"\n  url      = \"postgresql://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod\"\n}\n", "text/plain; charset=utf-8", true
	case ".log":
		if decoySensitivePath(low) || strings.Contains(low, "/logs/") {
			return "2026-12-27 12:00:01 INFO  app started with token a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\n2026-12-27 12:00:03 WARN  db password b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\n", "text/plain; charset=utf-8", true
		}
	case ".toml":
		if decoySensitivePath(low) || strings.Contains(low, "supabase") {
			return "[project]\nname = \"internal-app\"\n\n[auth]\nsite_url = \"https://app.prod.internal\"\nservice_role_key = \"sk-astra-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e\"\n", "text/plain; charset=utf-8", true
		}
	case ".rb":
		if decoySensitivePath(low) {
			return "STRIPE_SECRET_KEY = 'stripe_secret_7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e'\nDATABASE_PASSWORD = 'b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1'\n", "text/plain; charset=utf-8", true
		}
	case ".csv":
		if decoySensitivePath(low) {
			return "service,key,secret\naws,AKIA7F3A9C2E1B6D4A8F,9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\nstripe,stripe_secret_7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e,\n", "text/plain; charset=utf-8", true
		}
	case ".py":
		if decoySensitivePath(low) || base == "config.py" || base == "settings.py" || base == "local_settings.py" || base == "flask_config.py" {
			return "DATABASE_URL = 'postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod'\nSECRET_KEY = '9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c'\nAWS_ACCESS_KEY_ID = 'AKIA7F3A9C2E1B6D4A8F'\n", "text/plain; charset=utf-8", true
		}
	case ".txt":
		if decoySensitivePath(low) {
			return decoyEnv(host), "text/plain; charset=utf-8", true
		}
	case ".xml":
		if base == "config.xml" {
			return "", "", false
		}
		if decoySensitivePath(low) || base == "context.xml" || base == "persistence.xml" || base == "web.xml" || base == "server.xml" || base == "browserconfig.xml" || base == "crossdomain.xml" || base == "clientaccesspolicy.xml" || base == "database.xml" || base == "dbconfig.xml" || strings.Contains(base, "jenkins") || strings.Contains(base, "teamcity") {
			if strings.Contains(base, "jenkins") || strings.Contains(base, "teamcity") {
				return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config><secret>a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3</secret><githubToken>ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ</githubToken></config>\n", "application/xml; charset=utf-8", true
			}
			return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><database url=\"postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod\"/></configuration>\n", "application/xml; charset=utf-8", true
		}
	case ".conf":
		if decoySensitivePath(low) || base == "redis.conf" || base == "mongod.conf" {
			return "[database]\nhost = db.prod.internal\nuser = admin\npassword = b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\n", "text/plain; charset=utf-8", true
		}
	case ".db", ".sqlite", ".sqlite3":
		if decoySensitivePath(low) {
			return decoyEnv(host), "text/plain; charset=utf-8", true
		}
	}
	if strings.Contains(low, "/.svn/") {
		if base == "entries" {
			return "12\nsvn\nhttp://127.0.0.1/svn/prod\n", "text/plain; charset=utf-8", true
		}
		if base == "format" {
			return "12\n", "text/plain; charset=utf-8", true
		}
		if base == "wc.db" {
			return "SQLite format 3\x00\x10\x00\x01\x01\x00@  \x00\x00\x00\x00", "application/octet-stream", true
		}
		if strings.Contains(low, "/text-base/") {
			switch {
			case strings.Contains(base, ".php"):
				return decoyPHP(), "text/plain; charset=utf-8", true
			case strings.HasSuffix(base, ".py"):
				return "DATABASE_URL = 'postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod'\n", "text/plain; charset=utf-8", true
			case strings.HasSuffix(base, ".properties"):
				return "spring.datasource.password=b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\n", "text/plain; charset=utf-8", true
			default:
				return decoyEnv(host), "text/plain; charset=utf-8", true
			}
		}
	}
	if base == "credentials" || base == "aws_credentials" || base == "aws-credentials" || base == "mailer_url" || base == "mailer_config" || base == "mandrill_keys" {
		if decoySensitivePath(low) {
			return decoyEnv(host), "text/plain; charset=utf-8", true
		}
	}
	if strings.HasPrefix(base, ".") && decoySensitivePath(low) && base != ".env" {
		return decoyEnv(host), "text/plain; charset=utf-8", true
	}
	if strings.Contains(low, "/.mailer/") || strings.Contains(low, "/.mailer_dsn/") || base == ".msmtprc" || base == ".htpasswd" || base == ".credentials" || base == ".secrets" || base == ".claude.json" || strings.HasSuffix(low, "/.streamlit/secrets.toml") || base == ".dockercfg" || base == ".flaskenv" || base == ".production" || base == ".local" {
		switch base {
		case ".htpasswd":
			return "admin:$apr1$9f4c2a7e$h1K2lM3nO4pQ5rS6tU7vW8\n", "text/plain; charset=utf-8", true
		case ".dockercfg":
			return `{"185.210.153.154:2375":{"auth":"YWRtaW46ZGNrcl9wYXRfOWY0YzJhN2UxYjZkNG E4ZjNjMmUxYjBkOWE4ZjdlNmM=","email":"admin@prod.local"}}`, "application/json; charset=utf-8", true
		case ".claude.json":
			return `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3e2f1b0d9a8c7e6f5","refreshToken":"sk-ant-ort01-9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f8e7c6b3d","expiresAt":1799000000000}}`, "application/json; charset=utf-8", true
		default:
			return decoyEnv(host), "text/plain; charset=utf-8", true
		}
	}
	if decoySensitivePath(low) && (strings.HasPrefix(low, "/.azure/") || strings.HasPrefix(low, "/.heroku/") || strings.HasPrefix(low, "/.digitalocean/") || strings.HasPrefix(low, "/.do/") || strings.Contains(low, "/.config/gcloud/")) {
		return decoyEnv(host), "text/plain; charset=utf-8", true
	}
	return "", "", false
}
