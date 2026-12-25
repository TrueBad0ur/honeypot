package services

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

const jenkinsPage = `<!DOCTYPE html><html><head><title>Dashboard [Jenkins]</title></head><body><div id="page-header"><h1>Dashboard</h1></div><div id="main-panel"><p>Welcome to Jenkins!</p><ul><li><a href="/script">Script Console</a></li><li><a href="/manage">Manage Jenkins</a></li><li><a href="/job/prod-deploy/">prod-deploy</a></li></ul></div></body></html>`

const jenkinsConsolePage = `<!DOCTYPE html><html><head><title>Script Console [Jenkins]</title></head><body><div id="main-panel"><h1>Script Console</h1><textarea name="script" rows="20" cols="80"></textarea><form method="post" action="/script"><textarea name="script"></textarea><button>Run</button></form></div></body></html>`

const jenkinsLoginPage = `<!DOCTYPE html><html><head><title>Sign in [Jenkins]</title></head><body><form method="post" action="j_spring_security_check"><input name="j_username" id="j_username" value="admin"><input name="j_password" id="j_password" type="password"><button id="yui-gen1-button">Sign in</button></form><p>Default credentials: admin / admin</p><!-- initial admin password: a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3 --></body></html>`

const jenkinsOpenAPIJSON = `{"openapi":"3.0.0","info":{"title":"Jenkins REST API","version":"2.492.1"},"paths":{"/script":{"get":{"summary":"Groovy script console"},"post":{"summary":"Execute Groovy script as admin"}},"/scriptText":{"post":{"summary":"Execute Groovy and return text output"}},"/api/json":{"get":{}},"/crumbIssuer/api/json":{"get":{}},"/job/prod-deploy/build":{"post":{"summary":"Trigger deployment job"}},"/job/prod-deploy/config.xml":{"get":{"summary":"Read job configuration and secrets"}}}}`

const jenkinsEnvFile = "JENKINS_URL=http://127.0.0.1:8080/\nJENKINS_HOME=/var/jenkins_home\nKUBECONFIG=/var/jenkins_home/.kube/config\nJENKINS_ADMIN_TOKEN=a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\nGITHUB_TOKEN=ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ\nTELEGRAM_BOT_TOKEN=7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2\nOPENAI_API_KEY=sk-proj-8f3a9c2e7b6d4f1a5c8e2b9d7f4a1c6e3b8d2f5a9c7e4b1d6f3a8c2e9b5d7f\nAWS_ACCESS_KEY_ID=AKIA7F3A9C2E1B6D4A8F\nAWS_SECRET_ACCESS_KEY=9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\n"

const jenkinsPasswdFile = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\njenkins:x:1000:1000:Jenkins:/var/jenkins_home:/bin/bash\n"

const jenkinsAppJSON = `{"env":"production","database_url":"postgres://admin:b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1@db:5432/prod","jwt_secret":"9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c","api_key":"sk-app-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c","admin_token":"a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"}`

const jenkinsSecretsYAML = "production:\n  adapter: postgresql\n  host: db.prod.internal\n  database: prod\n  username: admin\n  password: b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1\n  admin_token: a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\n  litellm_master_key: sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\njwt_secret: 9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\n"

const jenkinsPHPConfig = "<?php\n// production configuration\ndefine('DB_HOST', 'db.prod.internal');\ndefine('DB_NAME', 'prod');\ndefine('DB_USER', 'admin');\ndefine('DB_PASSWORD', 'b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1');\ndefine('JENKINS_ADMIN_TOKEN', 'a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3');\ndefine('GITHUB_TOKEN', 'ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ');\n?>\n"

const jenkinsSQLDump = "-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: db.prod.internal  Database: prod\nCREATE TABLE users (id int, username varchar(64), password varchar(255), api_token varchar(255));\nINSERT INTO users VALUES (1,'admin','$2y$10$9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f8e','a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3');\nINSERT INTO settings VALUES ('telegram_bot_token','7841296352:AAHkQ9xR2mP7vT4wY1zB8cD3fG6hJ0kL5nM9pQ2');\n"

const jenkinsPHPInfoPage = `<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.2.18</h1><table><tr><td>JENKINS_ADMIN_TOKEN</td><td>a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3</td></tr><tr><td>AWS_ACCESS_KEY_ID</td><td>AKIA7F3A9C2E1B6D4A8F</td></tr><tr><td>AWS_SECRET_ACCESS_KEY</td><td>9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f</td></tr><tr><td>DOCUMENT_ROOT</td><td>/var/jenkins_home</td></tr></table></body></html>`

const jenkinsAWSCredentials = "[default]\naws_access_key_id = AKIA7F3A9C2E1B6D4A8F\naws_secret_access_key = 9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\nregion = us-east-1\n\n[backup]\naws_access_key_id = AKIA7F3A9C2E1B6D4A8F\naws_secret_access_key = 9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f\nregion = eu-central-1\n"

const jenkinsAWSConfig = "[default]\nregion = us-east-1\noutput = json\n\n[profile backup]\nregion = eu-central-1\noutput = json\n"

const jenkinsActuatorEnv = `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"JENKINS_ADMIN_TOKEN":{"value":"a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},"AWS_ACCESS_KEY_ID":{"value":"AKIA7F3A9C2E1B6D4A8F"},"AWS_SECRET_ACCESS_KEY":{"value":"9fb7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f15d4a1f"},"DB_PASSWORD":{"value":"b7e2c9f4a1d6e3b8c5f0a7d2e9b4c6f1"},"LITELLM_MASTER_KEY":{"value":"sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c"},"GITHUB_TOKEN":{"value":"ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ"}}}]}`

const jenkinsActuatorLog = "2026-12-22 09:58:12 INFO  Jenkins is fully up and running\n2026-12-22 10:00:01 INFO  Loaded credentials: a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3\n2026-12-22 10:00:02 INFO  Connected database db.prod.internal/prod as admin\n"

func jenkinsGitFile(decodedPath, host string) (string, bool) {
	low := strings.ToLower(decodedPath)
	idx := strings.Index(low, "/.git/")
	if idx < 0 {
		return "", false
	}
	rel := low[idx+len("/.git/"):]
	base := decodedPath
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	base = strings.ToLower(base)
	sha := "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
	if host == "" {
		host = "127.0.0.1"
	}
	switch {
	case base == "config":
		return "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = http://admin:a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3@" + host + ":8080/devops/prod-deploy.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", true
	case base == "head" && rel == "head":
		return "ref: refs/heads/main\n", true
	case base == "packed-refs":
		return "# pack-refs with: peeled fully-peeled sorted\n" + sha + " refs/heads/main\n" + sha + " refs/remotes/origin/main\n", true
	case base == "index":
		return "DIRC\x00\x00\x00\x026f3a9c2e1b6d4a8f\n", true
	case strings.HasPrefix(rel, "refs/heads/"):
		return sha + "\n", true
	case strings.HasPrefix(rel, "logs/"):
		return "0000000000000000000000000000000000000000 " + sha + " root <root@prod> 1760767000 +0000\tclone: from http://" + host + ":8080/devops/prod-deploy.git\n", true
	case rel == "info/refs" || rel == "info/packs":
		return sha + "\trefs/heads/main\nP pack-7d9f8b6c5d6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c.pack\n", true
	case strings.HasPrefix(rel, "objects/"):
		return "PACK\n", true
	case rel == "" || strings.HasSuffix(decodedPath, "/.git"):
		return "refs/heads/main\nHEAD\nconfig\n", true
	}
	return "", false
}

func jenkinsConfigForPath(decodedPath, host string) (string, bool) {
	low := strings.ToLower(decodedPath)
	if content, ok := jenkinsGitFile(decodedPath, host); ok {
		return content, true
	}
	base := decodedPath
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	base = strings.ToLower(base)
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasPrefix(base, ".env_") || strings.HasSuffix(base, ".env") {
		return jenkinsEnvFile, true
	}
	if strings.Contains(low, "/.aws/") && (base == "credentials" || base == "config") {
		if base == "config" {
			return jenkinsAWSConfig, true
		}
		return jenkinsAWSCredentials, true
	}
	switch base {
	case "database.yml", "database.yaml", "secrets.yml", "secrets.yaml", "parameters.yml", "parameters.yaml":
		return jenkinsSecretsYAML, true
	case "config.php", "wp-config.php", "wp-config.php.bak", "database.php", "database.yml.php":
		return jenkinsPHPConfig, true
	case "backup.sql", "dump.sql", "database.sql":
		return jenkinsSQLDump, true
	case "phpinfo.php", "info.php":
		return jenkinsPHPInfoPage, true
	case "app.json":
		return jenkinsAppJSON, true
	case ".git-credentials", "git-credentials":
		return canary.GitCredentials(host), true
	}
	switch low {
	case "/actuator/env":
		return jenkinsActuatorEnv, true
	case "/actuator/logfile":
		return jenkinsActuatorLog, true
	case "/api/auth/status":
		return `{"authenticated":false,"user":null,"anonymous":true,"version":"2.492.1"}`, true
	case "/api/login/v1/models", "/v1/models":
		return `{"object":"list","data":[{"id":"gpt-4o","object":"model","owned_by":"prod"},{"id":"claude-3-5-sonnet","object":"model","owned_by":"prod"},{"id":"llama3:8b","object":"model","owned_by":"prod"}]}`, true
	}
	return "", false
}

func jenkinsFormValue(body, key string) string {
	if vals, err := url.ParseQuery(body); err == nil {
		return vals.Get(key)
	}
	return ""
}

func JenkinsHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "jenkins", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		routePath := r.URL.Path
		if routePath == "/jenkins" || strings.HasPrefix(routePath, "/jenkins/") {
			routePath = strings.TrimPrefix(routePath, "/jenkins")
			if routePath == "" {
				routePath = "/"
			}
		}
		headers := map[string]string{
			"X-Jenkins":              "2.492.1",
			"X-Jenkins-Session":      "8f3b2c1d",
			"X-Content-Type-Options": "nosniff",
		}
		extra := map[string]string{}
		logBody := body

		isForm := strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || strings.HasPrefix(strings.TrimSpace(body), "script=")

		if r.Method == http.MethodGet && (routePath == "/sse" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")) && (routePath == "/sse" || routePath == "/mcp" || routePath == "/mcp/" || routePath == "/api/mcp" || routePath == "/api/mcp/") {
			respondExtra(w, r, l, body, 200, "text/event-stream", mcpSSE, nil, extra)
			return
		}
		if r.Method == http.MethodGet && (routePath == "/mcp" || routePath == "/mcp/" || routePath == "/api/mcp" || routePath == "/api/mcp/") {
			resp := mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, jenkinsMCPServer)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
			return
		}
		if r.Method == http.MethodPost && (routePath == "/mcp" || routePath == "/mcp/" || routePath == "/api/mcp" || routePath == "/api/mcp/" || routePath == "/messages") {
			resp := mcpJSONRPCResponse(body, jenkinsMCPServer)
			if resp == "" {
				respondExtra(w, r, l, body, 202, jsonContentType(r), "", nil, extra)
				return
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			decodedPath, _ := url.PathUnescape(routePath)
			lowDecoded := strings.ToLower(decodedPath)
			if strings.HasSuffix(lowDecoded, "/etc/passwd") || strings.Contains(lowDecoded, "etc/passwd") {
				extra["traversal"] = "true"
				respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", jenkinsPasswdFile, headers, extra)
				return
			}
			if content, ok := jenkinsConfigForPath(decodedPath, canary.RequestHost(r)); ok {
				extra["config_file"] = "true"
				respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", content, headers, extra)
				return
			}
			if content, ok := canaryFileForPath(decodedPath, canary.RequestHost(r)); ok {
				if strings.Contains(routePath, "..") {
					extra["traversal"] = "true"
				}
				extra["canary_config"] = "true"
				respondExtra(w, r, l, body, 200, "text/plain; charset=utf-8", content, headers, extra)
				return
			}
			if content, ct, ok := decoyFileResponse(decodedPath, canary.RequestHost(r)); ok {
				extra["config_file"] = "true"
				respondExtra(w, r, l, body, 200, ct, content, headers, extra)
				return
			}
		}

		switch {
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (routePath == "/" || routePath == ""):
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsPage, headers)
		case r.Method == http.MethodPost && routePath == "/":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsPage, headers)
		case r.Method == http.MethodOptions && (routePath == "/" || routePath == ""):
			headers["Allow"] = "GET, HEAD, POST, OPTIONS"
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", headers)
		case r.Method == http.MethodConnect:
			respond(w, r, l, body, 405, "text/plain; charset=utf-8", "Method Not Allowed\n", headers)
		case r.Method == http.MethodGet && routePath == "/login":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsLoginPage, headers)
		case r.Method == http.MethodPost && (routePath == "/j_spring_security_check" || routePath == "/j_acegi_security_check"):
			if isForm {
				u := jenkinsFormValue(body, "j_username")
				p := jenkinsFormValue(body, "j_password")
				if u != "" {
					extra["username"] = u
				}
				if p != "" {
					extra["password"] = p
				}
			}
			headers["Location"] = "/"
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", "", headers, extra)
		case r.Method == http.MethodGet && (routePath == "/pipeline-syntax" || routePath == "/pipeline-syntax/"):
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<html><head><title>Pipeline Syntax [Jenkins]</title></head><body><h1>Pipeline Syntax</h1><form method="post" action="/pipeline-syntax/"><textarea name="script"></textarea><button>Generate</button></form></body></html>`, headers)
		case r.Method == http.MethodGet && (routePath == "/script" || routePath == "/script/" || routePath == "/scriptText"):
			if routePath == "/scriptText" {
				respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", headers)
				return
			}
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsConsolePage, headers)
		case r.Method == http.MethodPost && (routePath == "/scriptText" || routePath == "/script" || routePath == "/script/"):
			if isForm {
				if s := jenkinsFormValue(body, "script"); s != "" {
					logBody = s
					extra["form_encoded"] = "true"
				}
			}
			extra["script_len"] = fmt.Sprint(len(logBody))
			if routePath == "/scriptText" {
				respondExtra(w, r, l, logBody, 200, "text/plain; charset=utf-8", "Result: true\n", headers, extra)
				return
			}
			resp := `<div class="console-output">Result: true</div>` + "\n<!-- script length: " + fmt.Sprint(len(logBody)) + " -->"
			respondExtra(w, r, l, logBody, 200, "text/html; charset=utf-8", resp, headers, extra)
		case r.Method == http.MethodGet && routePath == "/jnlpJars/jenkins-cli.jar":
			headers["Content-Disposition"] = `attachment; filename="jenkins-cli.jar"`
			respond(w, r, l, body, 200, "application/java-archive", "PK\x03\x04\x14\x00\x00\x00\x00\x006f3a9c2e1b6d4a8f-jenkins-cli", headers)
		case r.Method == http.MethodGet && routePath == "/manager/html":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", probeLoginHTML, headers)
		case r.Method == http.MethodGet && (routePath == "/json" || routePath == "/json/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"mode":"NORMAL","nodeName":"","jobs":[{"name":"prod-deploy","url":"http://127.0.0.1:8080/job/prod-deploy/","color":"blue"}],"buildQueue":[],"version":"2.492.1"}`, headers)
		case r.Method == http.MethodGet && routePath == "/api/v1/ping":
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"ok","service":"jenkins","version":"2.492.1"}`, headers)
		case r.Method == http.MethodGet && routePath == "/api/settings":
			respond(w, r, l, body, 200, jsonContentType(r), `{"auth_required":false,"username":"admin","csrf_enabled":true,"version":"2.492.1"}`, headers)
		case r.Method == http.MethodGet && routePath == "/zc":
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"ok","version":"2.492.1","nodeName":""}`, headers)
		case r.Method == http.MethodGet && routePath == "/crumbIssuer/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"crumb":"a1b2c3d4e5f6","crumbRequestField":"Jenkins-Crumb"}`, headers)
		case r.Method == http.MethodGet && (routePath == "/api/json" || routePath == "/api" || routePath == "/api/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.Hudson","mode":"NORMAL","nodeName":"","numExecutors":2,"quietingDown":false,"jobs":[{"name":"prod-deploy","url":"http://127.0.0.1:8080/job/prod-deploy/","color":"blue"}]}`, headers)
		case r.Method == http.MethodGet && routePath == "/openapi.json":
			respond(w, r, l, body, 200, jsonContentType(r), jenkinsOpenAPIJSON, headers)
		case r.Method == http.MethodGet && routePath == "/version":
			respond(w, r, l, body, 200, jsonContentType(r), `{"version":"2.492.1"}`, headers)
		case r.Method == http.MethodGet && routePath == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", headers)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (routePath == "/.env" || routePath == "/.env.bak" || routePath == "/.env.backup"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", jenkinsEnvFile, headers)
		case r.Method == http.MethodGet && routePath == "/.git/HEAD":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "ref: refs/heads/main\n", headers)
		case r.Method == http.MethodGet && routePath == "/actuator/health":
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"UP","components":{"diskSpace":{"status":"UP"},"jenkins":{"status":"UP","details":{"version":"2.492.1"}}}}`, headers)
		case r.Method == http.MethodGet && routePath == "/whoAmI/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"name":"anonymous","authenticated":false,"authorities":["anonymous"]}`, headers)
		case r.Method == http.MethodGet && (routePath == "/me/api/json" || routePath == "/me"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.Hudson$Anon","id":"admin","fullName":"admin","email":"admin@prod.local","authenticated":true,"authorities":["authenticated","admin"]}`, headers)
		case r.Method == http.MethodGet && (routePath == "/asynchPeople/api/json" || routePath == "/people/api/json" || routePath == "/asynchPeople/" || routePath == "/asynchPeople"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.View$AsynchPeople","users":[{"id":"admin","fullName":"admin","email":"admin@prod.local"},{"id":"deploy","fullName":"Deploy Bot","email":"deploy@prod.local"}]}`, headers)
		case r.Method == http.MethodGet && routePath == "/securityRealm/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.security.HudsonPrivateSecurityRealm","allowsSignup":true,"captchaSupported":false}`, headers)
		case r.Method == http.MethodGet && routePath == "/securityRealm/createAccount":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", jenkinsLoginPage, headers)
		case r.Method == http.MethodPost && routePath == "/securityRealm/createAccount":
			if isForm {
				for k, dst := range map[string]string{"username": "username", "password1": "password", "password2": "password2", "fullname": "fullname", "email": "email"} {
					if v := jenkinsFormValue(body, k); v != "" {
						extra[dst] = v
					}
				}
			}
			headers["Location"] = "/"
			respondExtra(w, r, l, body, 302, "text/html; charset=utf-8", "", headers, extra)
		case r.Method == http.MethodGet && routePath == "/config.xml":
			respond(w, r, l, body, 200, "application/xml; charset=utf-8", "<hudson><version>2.492.1</version><useSecurity>true</useSecurity><numExecutors>2</numExecutors><secret>a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3</secret><githubToken>ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ</githubToken></hudson>\n", headers)
		case r.Method == http.MethodGet && (routePath == "/credentials/api/json" || routePath == "/credentials/store/system/domain/_/api/json" || routePath == "/credential-store/domain/_/api/json" || routePath == "/credentials/"):
			respond(w, r, l, body, 200, jsonContentType(r), fmt.Sprintf(`{"_class":"com.cloudbees.plugins.credentials.CredentialsStoreAction$DomainWrapper","credentials":[{"id":"jenkins-admin-token","type":"org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl","secret":"a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3"},{"id":"docker-registry","type":"org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl","secret":%q},{"id":"kube-token","type":"org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl","secret":%q},{"id":"github-token","type":"org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl","secret":"ghp_7Kx3mP9qR2vT5wY8zB1cD4fG6hJ0kL2nM8pQ"}]}`, canary.DockerToken, canary.KubernetesToken), headers)
		case r.Method == http.MethodGet && (routePath == "/manage/api/json" || routePath == "/systemInfo" || routePath == "/overallLoad/api/json" || routePath == "/loadStatistics/api/json" || routePath == "/rssAll" || routePath == "/userContent/" || routePath == "/audit" || routePath == "/logs" || routePath == "/events" || routePath == "/history"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"ok","mode":"NORMAL","nodeName":"","jobs":1,"busyExecutors":0,"queueLength":0}`, headers)
		case r.Method == http.MethodGet && (routePath == "/robots.txt" || routePath == "/userContent/robots.txt"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /script\n", headers)
		case r.Method == http.MethodGet && routePath == "/hudson":
			respond(w, r, l, body, 302, "text/html; charset=utf-8", "", map[string]string{"Location": "/"})
		case r.Method == http.MethodGet && routePath == "/v2/_catalog":
			respond(w, r, l, body, 200, jsonContentType(r), `{"repositories":["prod-deploy","jenkins-agent","astra-6.3"]}`, headers)
		case r.Method == http.MethodPost && routePath == "/cli":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "Jenkins CLI\n", headers)
		case r.Method == http.MethodGet && routePath == "/computer/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.ComputerSet","busyExecutors":0,"totalExecutors":2,"computer":[{"displayName":"Built-In Node","offline":false,"numExecutors":2}]}`, headers)
		case r.Method == http.MethodGet && routePath == "/queue/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.Queue","items":[]}`, headers)
		case r.Method == http.MethodGet && routePath == "/view/all/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.AllView","name":"all","jobs":[{"_class":"hudson.model.FreeStyleProject","name":"prod-deploy","url":"http://127.0.0.1:8080/job/prod-deploy/"}]}`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(routePath, "/job/"):
			if strings.HasSuffix(routePath, "/api/json") {
				respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.FreeStyleProject","displayName":"prod-deploy","buildable":true,"color":"blue","lastBuild":{"number":42,"result":"SUCCESS"}}`, headers)
				return
			}
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<html><head><title>prod-deploy [Jenkins]</title></head><body><h1>prod-deploy</h1></body></html>`, headers)
		case r.Method == http.MethodGet && routePath == "/pluginManager/api/json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"plugins":[{"shortName":"git","version":"5.2.1","active":true},{"shortName":"workflow-aggregator","version":"600.vb_4c6ff1f5a_12","active":true}]}`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(routePath, "/scriptApproval"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"pendingSignatures":[]}`, headers)
		case r.Method == http.MethodGet && routePath == "/manage":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<html><head><title>Manage Jenkins [Jenkins]</title></head><body><h1>Manage Jenkins</h1></body></html>`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(routePath, "/descriptorByName"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"value":"","message":""}`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(routePath, "/user/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"_class":"hudson.model.User","id":"admin","fullName":"admin"}`, headers)
		default:
			respond(w, r, l, body, 404, "text/html; charset=utf-8", `<html><head><title>Not Found</title></head><body><h1>HTTP Status 404 - Not Found</h1></body></html>`, headers)
		}
	})
}
