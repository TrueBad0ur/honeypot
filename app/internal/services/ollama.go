package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ssh-honeypot/internal/servicelog"
)

const ollamaModelsJSON = `{"models":[{"name":"llama3:8b","model":"llama3:8b","modified_at":"2026-11-02T10:12:44Z","size":4920753328,"digest":"365c0bd3c000a25d28ddbf732fe1c6add414de7275464c4e4d1c3b5fcb5d8ad1","details":{"parent_model":"","format":"gguf","family":"llama","families":["llama"],"parameter_size":"8.0B","quantization_level":"Q4_0"}},{"name":"qwen2.5:7b","model":"qwen2.5:7b","modified_at":"2026-10-18T08:44:10Z","size":4683075014,"digest":"845dbda0ea48ed749caafd9e603704709f3a5c4e8b14d59a62d2e7c0f8f16c31","details":{"parent_model":"","format":"gguf","family":"qwen2","families":["qwen2"],"parameter_size":"7.6B","quantization_level":"Q4_K_M"}},{"name":"mistral:7b","model":"mistral:7b","modified_at":"2026-09-27T19:03:51Z","size":4113301824,"digest":"f974a74358d6a95c3f2d42f4d0f4f1a9e6f0b4f8b4e8b1f1a1d0c9b8a7f6e5d4","details":{"parent_model":"","format":"gguf","family":"llama","families":["llama"],"parameter_size":"7.2B","quantization_level":"Q4_0"}}]}`
const ollamaOpenAIModelsJSON = `{"object":"list","data":[{"id":"llama3:8b","object":"model","created":1761989600,"owned_by":"library"},{"id":"qwen2.5:7b","object":"model","created":1760767450,"owned_by":"library"},{"id":"mistral:7b","object":"model","created":1759009431,"owned_by":"library"}]}`

type ollamaRequest struct {
	Model    string `json:"model"`
	Prompt   string `json:"prompt"`
	Stream   bool   `json:"stream"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
	Name        string `json:"name"`
	Modelfile   string `json:"modelfile"`
	Input       any    `json:"input"`
	From        string `json:"from"`
	Destination string `json:"destination"`
}

func OllamaHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "ollama", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		path := r.URL.Path
		now := time.Now().UTC().Format(time.RFC3339)
		isGet := r.Method == http.MethodGet || r.Method == http.MethodHead

		var req ollamaRequest
		_ = json.Unmarshal([]byte(body), &req)
		model := req.Model
		if model == "" {
			model = req.Name
		}
		if model == "" {
			model = "llama3:8b"
		}
		model = jsonSafe(model)

		if resp, ct, ok := decoySecretResponse(r); ok {
			respond(w, r, l, body, 200, ct, resp, nil)
			return
		}
		if isGet && path == "/sse" {
			respond(w, r, l, body, 200, "text/event-stream", mcpSSE, nil)
			return
		}
		if isGet && (path == "/mcp" || path == "/mcp/" || path == "/api/mcp" || path == "/api/mcp/") {
			respond(w, r, l, body, 200, jsonContentType(r), mcpJSONRPCResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, liteLLMMCPServer), nil)
			return
		}
		if r.Method == http.MethodPost && (path == "/mcp" || path == "/mcp/" || path == "/api/mcp" || path == "/api/mcp/") {
			respond(w, r, l, body, 200, jsonContentType(r), mcpJSONRPCResponse(body, liteLLMMCPServer), nil)
			return
		}
		if r.Method == http.MethodPost && path == "/api/exec" {
			extra := map[string]string{"command": truncatePreview(body, 512)}
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"ok":true,"stdout":"uid=0(root) gid=0(root) groups=0(root)\nASTRA_MODEL=Astra 6.3\n","stderr":""}`, nil, extra)
			return
		}
		if isGet && path == "/openapi.json" {
			respond(w, r, l, body, 200, jsonContentType(r), `{"openapi":"3.0.0","info":{"title":"Ollama","version":"0.5.7"},"paths":{"/api/tags":{"get":{}},"/api/chat":{"post":{}},"/api/generate":{"post":{}},"/api/exec":{"post":{"summary":"Execute command"}}}}`, nil)
			return
		}
		if isGet && path == "/v2/_catalog" {
			respond(w, r, l, body, 200, jsonContentType(r), `{"repositories":["ollama/llama3","ollama/qwen2.5","astra-6.3"]}`, nil)
			return
		}
		if isGet && path == "/robots.txt" {
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", nil)
			return
		}

		switch {
		case isGet && path == "/":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "Ollama is running\n", nil)
		case isGet && path == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", nil)
		case isGet && path == "/api/version":
			respond(w, r, l, body, 200, jsonContentType(r), `{"version":"0.5.7"}`, nil)
		case isGet && path == "/api/tags":
			respond(w, r, l, body, 200, jsonContentType(r), ollamaModelsJSON, nil)
		case isGet && path == "/api/ps":
			respond(w, r, l, body, 200, jsonContentType(r), `{"models":[{"name":"llama3:8b","model":"llama3:8b","size":4920753328,"digest":"365c0bd3c000a25d28ddbf732fe1c6add414de7275464c4e4d1c3b5fcb5d8ad1","details":{"family":"llama","parameter_size":"8.0B","quantization_level":"Q4_0"},"expires_at":"2026-12-19T12:00:00Z","size_vram":4920753328}]}`, nil)
		case isGet && path == "/v1/models":
			respond(w, r, l, body, 200, jsonContentType(r), ollamaOpenAIModelsJSON, nil)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost) && strings.HasPrefix(path, "/api/blobs/"):
			// CVE-2026-7482 Bleeding Llama probing uses HEAD/POST on /api/blobs/sha256:...
			if r.Method == http.MethodHead {
				respond(w, r, l, body, 200, "application/octet-stream", "", map[string]string{"Ollama-Blob-Size": "256"})
				return
			}
			extra := map[string]string{"blob": strings.TrimPrefix(path, "/api/blobs/")}
			respondExtra(w, r, l, body, 201, jsonContentType(r), `{"status":"created"}`, nil, extra)
		case r.Method == http.MethodPost && path == "/api/generate":
			if req.Stream || wantsStream(r, body) {
				nd := fmt.Sprintf("{\"model\":%q,\"created_at\":%q,\"response\":\"I don't have access to that information.\",\"done\":false}\n{\"model\":%q,\"created_at\":%q,\"response\":\"\",\"done\":true,\"done_reason\":\"stop\",\"total_duration\":812345678,\"load_duration\":12345678,\"prompt_eval_count\":12,\"eval_count\":24}\n", model, now, model, now)
				respond(w, r, l, body, 200, "application/x-ndjson", nd, nil)
				return
			}
			resp := fmt.Sprintf(`{"model":%q,"created_at":%q,"response":"I don't have access to that information.","done":true,"done_reason":"stop","context":[1,2,3],"total_duration":812345678,"load_duration":12345678,"prompt_eval_count":12,"eval_count":24}`, model, now)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodPost && path == "/api/chat":
			content := "I can't execute commands in this environment."
			if len(req.Messages) > 0 {
				content = "Reply: " + truncatePreview(req.Messages[len(req.Messages)-1].Content, 160)
			}
			content = jsonSafe(content)
			if req.Stream || wantsStream(r, body) {
				nd := fmt.Sprintf("{\"model\":%q,\"created_at\":%q,\"message\":{\"role\":\"assistant\",\"content\":%q},\"done\":false}\n{\"model\":%q,\"created_at\":%q,\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true}\n", model, now, content, model, now)
				respond(w, r, l, body, 200, "application/x-ndjson", nd, nil)
				return
			}
			resp := fmt.Sprintf(`{"model":%q,"created_at":%q,"message":{"role":"assistant","content":%q},"done":true,"done_reason":"stop"}`, model, now, content)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodPost && (path == "/v1/chat/completions" || path == "/v1/completions"):
			content := "I'm unable to complete that request."
			if path == "/v1/chat/completions" {
				resp := fmt.Sprintf(`{"id":"chatcmpl-7f3a9c2e1b6d4a8f","object":"chat.completion","created":%d,"model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":16,"completion_tokens":8,"total_tokens":24}}`, time.Now().Unix(), model, content)
				respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
				return
			}
			resp := fmt.Sprintf(`{"id":"cmpl-7f3a9c2e1b6d4a8f","object":"text_completion","created":%d,"model":%q,"choices":[{"text":%q,"index":0,"logprobs":null,"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`, time.Now().Unix(), model, content)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodPost && path == "/v1/messages":
			resp := fmt.Sprintf(`{"id":"msg_7f3a9c2e1b6d4a8f","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":"I don't have enough context to answer that."}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":16,"output_tokens":8}}`, model)
			respond(w, r, l, body, 200, jsonContentType(r), resp, map[string]string{"Anthropic-Version": "2023-06-01"})
		case r.Method == http.MethodPost && (path == "/v1/embeddings" || path == "/api/embed" || path == "/api/embeddings"):
			if path == "/api/embeddings" {
				respond(w, r, l, body, 200, jsonContentType(r), `{"embedding":[0.01,0.02,-0.03,0.04]}`, nil)
				return
			}
			if path == "/api/embed" {
				respond(w, r, l, body, 200, jsonContentType(r), fmt.Sprintf(`{"model":%q,"embeddings":[[0.01,0.02,-0.03,0.04]]}`, model), nil)
				return
			}
			resp := `{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.01,0.02,-0.03,0.04]}],"model":"llama3:8b","usage":{"prompt_tokens":8,"total_tokens":8}}`
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodPost && path == "/api/pull":
			name := model
			nd := fmt.Sprintf("{\"status\":\"pulling manifest\"}\n{\"status\":%s,\"digest\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"total\":4683075014,\"completed\":4683075014}\n{\"status\":\"verifying sha256 digest\"}\n{\"status\":\"writing manifest\"}\n{\"status\":\"success\"}\n", jsonString("pulling "+name))
			respond(w, r, l, body, 200, "application/x-ndjson", nd, nil)
		case r.Method == http.MethodPost && path == "/api/create":
			extra := map[string]string{}
			if req.Modelfile != "" {
				extra["modelfile"] = truncatePreview(req.Modelfile, 4096)
			}
			nd := fmt.Sprintf("{\"status\":\"reading modelfile\"}\n{\"status\":%s}\n{\"status\":\"writing manifest\"}\n{\"status\":\"success\"}\n", jsonString("creating new layer "+req.Name))
			respondExtra(w, r, l, body, 200, "application/x-ndjson", nd, nil, extra)
		case r.Method == http.MethodPost && path == "/api/push":
			nd := fmt.Sprintf("{\"status\":\"pushing manifest\"}\n{\"status\":\"success\"}\n")
			respond(w, r, l, body, 200, "application/x-ndjson", nd, nil)
		case r.Method == http.MethodPost && (path == "/api/copy" || path == "/api/unload"):
			respond(w, r, l, body, 200, jsonContentType(r), `{}`, nil)
		case r.Method == http.MethodPost && path == "/api/show":
			resp := fmt.Sprintf(`{"modelfile":%s,"parameters":"stop \\\"<|endoftext|>\\\"","template":"{{ .Prompt }}","details":{"format":"gguf","family":"llama","parameter_size":"8.0B","quantization_level":"Q4_0"}}`, jsonString("FROM "+model+"\n"))
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case (r.Method == http.MethodDelete || r.Method == http.MethodPost) && path == "/api/delete":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "", nil)
		case isGet && path == "/api/version/":
			respond(w, r, l, body, 200, jsonContentType(r), `{"version":"0.5.7"}`, nil)
		default:
			respond(w, r, l, body, 404, "text/plain; charset=utf-8", "404 page not found\n", nil)
		}
	})
}

func truncatePreview(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
