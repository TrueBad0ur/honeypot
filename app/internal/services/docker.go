package services

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"ssh-honeypot/internal/canary"
	"ssh-honeypot/internal/servicelog"
)

const dockerEventJSON = `{"Type":"container","Action":"start","Actor":{"ID":"9f3b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","Attributes":{"image":"nginx:1.25","name":"web","privileged":"true"}},"scope":"local","time":1760767000}` + "\n"

const dockerVersionJSON = `{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"26.1.5","Details":{"ApiVersion":"1.45","Arch":"amd64","BuildTime":"2026-01-15T10:00:00.000000000+00:00","Experimental":"false","GitCommit":"411e817","GoVersion":"go1.21.13","KernelVersion":"6.1.0-21-amd64","MinAPIVersion":"1.12","Os":"linux"}}],"Version":"26.1.5","ApiVersion":"1.45","MinAPIVersion":"1.12","GitCommit":"411e817","GoVersion":"go1.21.13","Os":"linux","Arch":"amd64","KernelVersion":"6.1.0-21-amd64","BuildTime":"2026-01-15T10:00:00.000000000+00:00"}`

const dockerContainersJSON = `[{"Id":"9f3b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","Names":["/web"],"Image":"nginx:1.25","ImageID":"sha256:4f6b2c1d","Command":"nginx -g 'daemon off;'","Created":1760767000,"Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp"}],"Labels":{},"State":"running","Status":"Up 2 days","HostConfig":{"NetworkMode":"default"},"NetworkSettings":{"Networks":{}}}]`

const dockerImagesJSON = `[{"Id":"sha256:4f6b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","ParentId":"","RepoTags":["nginx:1.25","nginx:latest"],"Created":1760767000,"Size":187654321,"SharedSize":-1,"VirtualSize":187654321,"Labels":{}},{"Id":"sha256:8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b","ParentId":"","RepoTags":["alpine:latest"],"Created":1760767000,"Size":7340021,"SharedSize":-1,"VirtualSize":7340021,"Labels":{}}]`

const dockerSecretsJSON = `[{"ID":"simsecret0000000000000000000000000000000000000000000000000000001","CreatedAt":"2026-10-18T08:44:10Z","UpdatedAt":"2026-10-18T08:44:10Z","Spec":{"Name":"db_password","Labels":{}}},{"ID":"simsecret0000000000000000000000000000000000000000000000000000002","CreatedAt":"2026-12-10T09:12:00Z","UpdatedAt":"2026-12-10T09:12:00Z","Spec":{"Name":"registry_token","Labels":{}}}]`

func stripDockerVersion(path string) string {
	if strings.HasPrefix(path, "/v1.") {
		rest := path[4:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return rest[i:]
		}
	}
	return path
}

func fakeDockerID(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func dockerContainerID(path, suffix string) string {
	id := strings.TrimPrefix(path, "/containers/")
	id = strings.TrimSuffix(id, suffix)
	if i := strings.IndexByte(id, '/'); i >= 0 {
		id = id[:i]
	}
	return id
}

func dockerBodyExtra(body string) map[string]string {
	extra := map[string]string{}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil
	}
	if v, ok := m["Image"].(string); ok && v != "" {
		extra["image"] = v
	}
	if v, ok := m["Cmd"]; ok {
		if b, err := json.Marshal(v); err == nil {
			extra["cmd"] = truncatePreview(string(b), 1024)
		}
	}
	if v, ok := m["Entrypoint"]; ok {
		if b, err := json.Marshal(v); err == nil {
			extra["entrypoint"] = truncatePreview(string(b), 512)
		}
	}
	if hc, ok := m["HostConfig"].(map[string]any); ok {
		if p, ok := hc["Privileged"].(bool); ok && p {
			extra["privileged"] = "true"
		}
		if v, ok := hc["Binds"]; ok {
			if b, err := json.Marshal(v); err == nil {
				extra["binds"] = truncatePreview(string(b), 512)
			}
		}
		if v, ok := hc["PidMode"].(string); ok && v != "" {
			extra["pid_mode"] = v
		}
		if v, ok := hc["NetworkMode"].(string); ok && v != "" {
			extra["network_mode"] = v
		}
		if v, ok := hc["CapAdd"]; ok {
			if b, err := json.Marshal(v); err == nil {
				extra["cap_add"] = truncatePreview(string(b), 256)
			}
		}
	}
	return extra
}

func DockerHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "docker", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := stripDockerVersion(r.URL.Path)
		headers := map[string]string{"Api-Version": "1.45", "Docker-Experimental": "false", "Ostype": "linux"}
		extra := map[string]string{}
		if resp, ct, ok := decoySecretResponse(r); ok {
			respondExtra(w, r, l, body, 200, ct, resp, headers, extra)
			return
		}

		if r.Method == http.MethodGet && p == "/favicon.ico" {
			respond(w, r, l, body, 204, "image/x-icon", "", headers)
			return
		}
		if r.Method == http.MethodGet && (p == "/sse" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")) && (p == "/sse" || p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			respondExtra(w, r, l, body, 200, "text/event-stream", mcpSSE, headers, extra)
			return
		}
		if r.Method == http.MethodGet && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			resp := mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, dockerMCPServer)
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
			return
		}
		if r.Method == http.MethodPost && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			resp := mcpJSONRPCResponse(body, dockerMCPServer)
			if resp == "" {
				respondExtra(w, r, l, body, 202, jsonContentType(r), "", headers, extra)
				return
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
			return
		}

		switch {
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && (p == "/" || p == ""):
			respBody := `{"message":"Docker Engine API","version":"26.1.5","api_version":"1.45","auth":"token","containers":2,"endpoints":["/containers/json","/images/json","/secrets","/swarm","/events","/auth"]}`
			if r.Method == http.MethodHead {
				respBody = ""
			}
			respond(w, r, l, body, 200, jsonContentType(r), respBody, headers)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && p == "/_ping":
			respBody := "OK"
			if r.Method == http.MethodHead {
				respBody = ""
			}
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", respBody, headers)
		case r.Method == http.MethodGet && p == "/version":
			respond(w, r, l, body, 200, jsonContentType(r), dockerVersionJSON, headers)
		case r.Method == http.MethodGet && p == "/openapi.json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"openapi":"3.0.0","info":{"title":"Docker Engine API","version":"26.1.5"},"paths":{"/version":{"get":{}},"/info":{"get":{}},"/containers/json":{"get":{}},"/images/json":{"get":{}},"/auth":{"post":{}}}}`, headers)
		case r.Method == http.MethodGet && p == "/info":
			respond(w, r, l, body, 200, jsonContentType(r), `{"ID":"7c3f9a21b6d4a8f3c2e1b0d9a8f7e6c2b5d4a1f8e7c6b3d5a2f9e0c1d4b7a80","Containers":1,"ContainersRunning":1,"ContainersPaused":0,"ContainersStopped":0,"Images":2,"Driver":"overlay2","MemTotal":8589934592,"NCPU":4,"KernelVersion":"6.1.0-21-amd64","OperatingSystem":"Debian GNU/Linux 12 (bookworm)","OSType":"linux","Architecture":"x86_64","Name":"kali","DockerRootDir":"/var/lib/docker","ServerVersion":"26.1.5"}`, headers)
		case r.Method == http.MethodGet && p == "/system/df":
			respond(w, r, l, body, 200, jsonContentType(r), `{"LayersSize":187654321,"Images":[{"Id":"sha256:4f6b2c1d","RepoTags":["nginx:1.25"],"Size":187654321}],"Containers":[{"Id":"9f3b2c1d","Names":["/web"],"Image":"nginx:1.25","State":"running","SizeRw":4096}],"Volumes":[],"BuildCache":[]}`, headers)
		case r.Method == http.MethodGet && p == "/containers/json":
			respond(w, r, l, body, 200, jsonContentType(r), dockerContainersJSON, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
			resp := `{"Id":"` + id + `","Created":"2026-10-18T08:44:10Z","Path":"nginx","Args":["-g","daemon off;"],"State":{"Status":"running","Running":true,"Pid":1,"ExitCode":0},"Image":"sha256:4f6b2c1d","Name":"/web","HostConfig":{"NetworkMode":"default","Privileged":false},"Config":{"Image":"nginx:1.25","Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["nginx","-g","daemon off;"]}}`
			respond(w, r, l, body, 200, jsonContentType(r), resp, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/logs"):
			respond(w, r, l, body, 200, "application/vnd.docker.raw-stream", "2026-12-19T00:00:00Z INFO nginx started\n2026-12-19T00:00:01Z INFO listening on 0.0.0.0:80\n", headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/stats"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"read":"2026-12-19T00:00:00Z","cpu_stats":{"cpu_usage":{"total_usage":123456789},"system_cpu_usage":987654321},"memory_stats":{"usage":7340032,"limit":8589934592},"pids_stats":{"current":4}}`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/top"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"Titles":["UID","PID","PPID","C","STIME","TTY","TIME","CMD"],"Processes":[["root","1","0","0","00:00","?","00:00:01","nginx -g daemon off;"]]}`, headers)
		case r.Method == http.MethodPost && p == "/containers/create":
			id := fakeDockerID(body + r.RemoteAddr)
			extra = dockerBodyExtra(body)
			resp := `{"Id":"` + id + `","Warnings":[]}`
			respondExtra(w, r, l, body, 201, jsonContentType(r), resp, headers, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/attach"):
			extra := map[string]string{"container_id": truncatePreview(dockerContainerID(p, "/attach"), 128)}
			if hijacker, ok := w.(http.Hijacker); ok {
				conn, buf, err := hijacker.Hijack()
				if err == nil {
					l.logRequest(r, body, 101, "", extra)
					_, _ = buf.WriteString("HTTP/1.1 101 UPGRADED\r\nApi-Version: 1.45\r\nDocker-Experimental: false\r\nOstype: linux\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
					stream := "root@9f3b2c1d4e5f:/# id\r\nuid=0(root) gid=0(root) groups=0(root)\r\nroot@9f3b2c1d4e5f:/# cat /run/secrets/db_password\r\n7b3e9a1c5d2f8e4a6c0b9d7e3f1a8c5b\r\n"
					frame := make([]byte, 8+len(stream))
					frame[0] = 1
					binary.BigEndian.PutUint32(frame[4:8], uint32(len(stream)))
					copy(frame[8:], stream)
					_, _ = buf.Write(frame)
					_ = buf.Flush()
					_ = conn.Close()
					return
				}
			}
			respondExtra(w, r, l, body, 101, "application/vnd.docker.raw-stream", "", headers, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
			respond(w, r, l, body, 204, "", "", headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && (strings.HasSuffix(p, "/stop") || strings.HasSuffix(p, "/kill") || strings.HasSuffix(p, "/restart")):
			respond(w, r, l, body, 204, "", "", headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/wait"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"StatusCode":0}`, headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/update"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"Warnings":[]}`, headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/resize"):
			respond(w, r, l, body, 200, "", "", headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			id := fakeDockerID("exec:" + body + r.RemoteAddr)
			extra = dockerBodyExtra(body)
			respondExtra(w, r, l, body, 201, jsonContentType(r), `{"Id":"`+id+`"}`, headers, extra)
		case (r.Method == http.MethodPost || r.Method == http.MethodPut) && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/archive"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", headers)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			respond(w, r, l, body, 204, "", "", headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/"):
			respond(w, r, l, body, 200, "application/vnd.docker.raw-stream", "", headers)
		case r.Method == http.MethodGet && p == "/images/json":
			respond(w, r, l, body, 200, jsonContentType(r), dockerImagesJSON, headers)
		case r.Method == http.MethodPost && p == "/images/create":
			ref := r.URL.Query().Get("fromImage")
			tag := r.URL.Query().Get("tag")
			if ref != "" {
				extra["fromImage"] = ref
				if tag != "" {
					extra["tag"] = tag
				}
			}
			resp := `{"status":"Pulling from library/` + strings.TrimPrefix(ref, "library/") + `","id":"latest"}` + "\n" + `{"status":"Status: Image is up to date for ` + ref + `"}` + "\n"
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"Id":"sha256:4f6b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","RepoTags":["nginx:1.25","nginx:latest"],"Created":"2026-10-18T08:44:10Z","Size":187654321,"Architecture":"amd64","Os":"linux","Config":{"User":"","Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["nginx","-g","daemon off;"]}}`, headers)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/images/"):
			respond(w, r, l, body, 200, jsonContentType(r), `[{"Untagged":"nginx:latest"}]`, headers)
		case r.Method == http.MethodPost && p == "/images/search":
			respond(w, r, l, body, 200, jsonContentType(r), `[{"description":"Official build of Alpine Linux","is_official":true,"is_automated":false,"name":"alpine","star_count":10000}]`, headers)
		case r.Method == http.MethodPost && p == "/build":
			respond(w, r, l, body, 200, jsonContentType(r), `{"stream":"Step 1/1 : FROM alpine:latest\n"}`+"\n"+`{"stream":"Successfully built "}`+"\n", headers)
		case r.Method == http.MethodGet && p == "/networks":
			respond(w, r, l, body, 200, jsonContentType(r), `[{"Name":"bridge","Id":"0000000000000000000000000000000000000000000000000000000000000001","Driver":"bridge","Scope":"local"}]`, headers)
		case r.Method == http.MethodPost && p == "/networks/create":
			id := fakeDockerID(body + r.RemoteAddr)
			respond(w, r, l, body, 201, jsonContentType(r), `{"Id":"`+id+`","Warning":""}`, headers)
		case r.Method == http.MethodGet && p == "/volumes":
			respond(w, r, l, body, 200, jsonContentType(r), `{"Volumes":[],"Warnings":null}`, headers)
		case r.Method == http.MethodPost && p == "/volumes/create":
			respond(w, r, l, body, 201, jsonContentType(r), `{"Driver":"local","Mountpoint":"/var/lib/docker/volumes/data/_data","Name":"data","Options":{},"Scope":"local"}`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/volumes/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"Driver":"local","Mountpoint":"/var/lib/docker/volumes/data/_data","Name":"data","Options":{},"Scope":"local"}`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/exec/"), "/json")
			resp := fmt.Sprintf(`{"ID":%q,"Running":false,"ExitCode":0,"ProcessConfig":{"entrypoint":["/bin/sh"],"arguments":["-c","id"]},"OpenStdin":false,"OpenStderr":true,"OpenStdout":true,"CanRemove":false,"ContainerID":"9f3b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","DetachKeys":""}`, id)
			respond(w, r, l, body, 200, jsonContentType(r), resp, headers)
		case r.Method == http.MethodGet && p == "/secrets":
			respond(w, r, l, body, 200, jsonContentType(r), dockerSecretsJSON, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/secrets/"):
			name := strings.TrimPrefix(p, "/secrets/")
			extra := map[string]string{"secret_name": truncatePreview(name, 256)}
			resp := fmt.Sprintf(`{"ID":"sec_%s","Version":{"Index":1},"CreatedAt":"2026-12-01T00:00:00Z","UpdatedAt":"2026-12-01T00:00:00Z","Spec":{"Name":%s,"Labels":{}}}`, serviceUUID(name)[:12], jsonString(name))
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		case r.Method == http.MethodGet && p == "/configs":
			respond(w, r, l, body, 200, jsonContentType(r), `[]`, headers)
		case r.Method == http.MethodGet && (p == "/services" || p == "/tasks" || p == "/nodes"):
			respond(w, r, l, body, 200, jsonContentType(r), `[]`, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/swarm"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"ID":"swarm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c","Version":{"Index":1},"JoinTokens":{"Worker":"SWMTKN-1-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c","Manager":"SWMTKN-1-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c-manager"}}`, headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/swarm/init"):
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "swarm-node-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\n", headers)
		case r.Method == http.MethodPost && p == "/auth":
			respond(w, r, l, body, 200, jsonContentType(r), `{"Status":"Login Succeeded","IdentityToken":"`+canary.DockerToken+`"}`, headers)
		case r.Method == http.MethodGet && p == "/events":
			respond(w, r, l, body, 200, jsonContentType(r), dockerEventJSON, headers)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/archive"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/archive")
			extra["container_id"] = truncatePreview(id, 128)
			extra["archive_path"] = r.URL.Query().Get("path")
			headers["X-Docker-Container-Path-Stat"] = base64.StdEncoding.EncodeToString([]byte(`{"name":"u","size":1024,"mode":33188,"mtime":"2026-12-24T00:00:00Z","linkTarget":""}`))
			respBody := "docker-archive\n"
			if r.Method == http.MethodHead {
				respBody = ""
			}
			respondExtra(w, r, l, body, 200, "application/x-tar", respBody, headers, extra)
		case r.Method == http.MethodGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", headers)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), `{"message":"page not found"}`, headers)
		}
	})
}
