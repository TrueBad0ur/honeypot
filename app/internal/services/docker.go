package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"ssh-honeypot/internal/servicelog"
)

const dockerVersionJSON = `{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine","Version":"26.1.5","Details":{"ApiVersion":"1.45","Arch":"amd64","BuildTime":"2026-01-15T10:00:00.000000000+00:00","Experimental":"false","GitCommit":"411e817","GoVersion":"go1.21.13","KernelVersion":"6.1.0-21-amd64","MinAPIVersion":"1.12","Os":"linux"}}],"Version":"26.1.5","ApiVersion":"1.45","MinAPIVersion":"1.12","GitCommit":"411e817","GoVersion":"go1.21.13","Os":"linux","Arch":"amd64","KernelVersion":"6.1.0-21-amd64","BuildTime":"2026-01-15T10:00:00.000000000+00:00"}`

const dockerContainersJSON = `[{"Id":"9f3b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","Names":["/web"],"Image":"nginx:1.25","ImageID":"sha256:4f6b2c1d","Command":"nginx -g 'daemon off;'","Created":1760767000,"Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp"}],"Labels":{},"State":"running","Status":"Up 2 days","HostConfig":{"NetworkMode":"default"},"NetworkSettings":{"Networks":{}}}]`

const dockerImagesJSON = `[{"Id":"sha256:4f6b2c1d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b","ParentId":"","RepoTags":["nginx:1.25","nginx:latest"],"Created":1760767000,"Size":187654321,"SharedSize":-1,"VirtualSize":187654321,"Labels":{}}]`

type dockerCreateRequest struct {
	Image        string         `json:"Image"`
	Cmd          any            `json:"Cmd"`
	Entrypoint   any            `json:"Entrypoint"`
	HostConfig   map[string]any `json:"HostConfig"`
	ExposedPorts map[string]any `json:"ExposedPorts"`
}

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

func DockerHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "docker", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := stripDockerVersion(r.URL.Path)
		headers := map[string]string{"Api-Version": "1.45", "Docker-Experimental": "false", "Ostype": "linux"}

		switch {
		case r.Method == http.MethodGet && p == "/_ping":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "OK", headers)
		case r.Method == http.MethodHead && p == "/_ping":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", headers)
		case r.Method == http.MethodGet && p == "/version":
			respond(w, r, l, body, 200, jsonContentType(r), dockerVersionJSON, headers)
		case r.Method == http.MethodGet && p == "/info":
			respond(w, r, l, body, 200, jsonContentType(r), `{"ID":"SIMULATED:7c3f9a21","Containers":1,"ContainersRunning":1,"ContainersPaused":0,"ContainersStopped":0,"Images":1,"Driver":"overlay2","MemTotal":8589934592,"NCPU":4,"KernelVersion":"6.1.0-21-amd64","OperatingSystem":"Debian GNU/Linux 12 (bookworm)","OSType":"linux","Architecture":"x86_64","Name":"kali"}`, headers)
		case r.Method == http.MethodGet && p == "/containers/json":
			respond(w, r, l, body, 200, jsonContentType(r), dockerContainersJSON, headers)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
			resp := `{"Id":"` + id + `","Created":"2026-10-18T08:44:10Z","Path":"nginx","Args":["-g","daemon off;"],"State":{"Status":"running","Running":true,"Pid":1,"ExitCode":0},"Image":"sha256:4f6b2c1d","Name":"/web","HostConfig":{"NetworkMode":"default","Privileged":false},"Config":{"Image":"nginx:1.25","Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["nginx","-g","daemon off;"]}}`
			respond(w, r, l, body, 200, jsonContentType(r), resp, headers)
		case r.Method == http.MethodPost && p == "/containers/create":
			var req dockerCreateRequest
			_ = json.Unmarshal([]byte(body), &req)
			id := fakeDockerID(body + r.RemoteAddr)
			resp := `{"Id":"` + id + `","Warnings":[]}`
			respond(w, r, l, body, 201, jsonContentType(r), resp, headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && (strings.HasSuffix(p, "/start") || strings.HasSuffix(p, "/stop") || strings.HasSuffix(p, "/kill") || strings.HasSuffix(p, "/restart") || strings.HasSuffix(p, "/wait")):
			respond(w, r, l, body, 204, "", "", headers)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			respond(w, r, l, body, 204, "", "", headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			id := fakeDockerID("exec:" + body + r.RemoteAddr)
			respond(w, r, l, body, 201, jsonContentType(r), `{"Id":"`+id+`"}`, headers)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/"):
			respond(w, r, l, body, 200, "application/vnd.docker.raw-stream", "", headers)
		case r.Method == http.MethodGet && p == "/images/json":
			respond(w, r, l, body, 200, jsonContentType(r), dockerImagesJSON, headers)
		case r.Method == http.MethodPost && p == "/images/create":
			ref := r.URL.Query().Get("fromImage")
			resp := `{"status":"Pulling from library/` + strings.TrimPrefix(ref, "library/") + `","id":"latest"}` + "\n" + `{"status":"Status: Image is up to date for ` + ref + `"}` + "\n"
			respond(w, r, l, body, 200, jsonContentType(r), resp, headers)
		case r.Method == http.MethodGet && p == "/networks":
			respond(w, r, l, body, 200, jsonContentType(r), `[{"Name":"bridge","Id":"0000000000000000000000000000000000000000000000000000000000000001","Driver":"bridge","Scope":"local"}]`, headers)
		case r.Method == http.MethodGet && p == "/volumes":
			respond(w, r, l, body, 200, jsonContentType(r), `{"Volumes":[],"Warnings":null}`, headers)
		case r.Method == http.MethodGet && p == "/events":
			respond(w, r, l, body, 200, jsonContentType(r), "", headers)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), `{"message":"page not found"}`, headers)
		}
	})
}
