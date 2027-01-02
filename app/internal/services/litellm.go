package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ssh-honeypot/internal/servicelog"
)

const liteLLMModelsJSON = `{"object":"list","data":[{"id":"gpt-4o","object":"model","created":1727078400,"owned_by":"openai"},{"id":"claude-3-5-sonnet-20241022","object":"model","created":1729209600,"owned_by":"anthropic"},{"id":"llama3-70b","object":"model","created":1716163200,"owned_by":"meta"}]}`

const liteLLMModelInfoJSON = `{"data":[{"model_name":"gpt-4o","litellm_params":{"model":"openai/gpt-4o","api_base":"https://api.openai.com/v1","api_key":"os.environ/OPENAI_API_KEY"}},{"model_name":"claude-3-5-sonnet-20241022","litellm_params":{"model":"anthropic/claude-3-5-sonnet-20241022","api_base":"https://api.openai.com/v1","api_key":"os.environ/ANTHROPIC_API_KEY"}},{"model_name":"llama3-70b","litellm_params":{"model":"together_ai/meta-llama/llama3-70b","api_base":"https://api.openai.com/v1","api_key":"os.environ/TOGETHER_API_KEY"}}]}`

const liteLLMKeyInfoJSON = `{"key_name":"default","info":{"key":"sk-litellm-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e","key_name":"default","key_alias":"default","spend":0.0,"max_budget":null,"models":["gpt-4o","claude-3-5-sonnet-20241022","llama3-70b"],"created_at":"2026-01-01T00:00:00Z","expires":null}}`

const liteLLMMetrics = "# HELP litellm_requests_total Total number of requests.\n# TYPE litellm_requests_total counter\nlitellm_requests_total{model=\"gpt-4o\",status=\"200\"} 12\n# HELP litellm_spend_total Total spend in USD.\n# TYPE litellm_spend_total counter\nlitellm_spend_total 0.42\n"

type liteLLMMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type liteLLMTool struct {
	Name     string `json:"name"`
	Function struct {
		Name string `json:"name"`
	} `json:"function"`
}

type liteLLMRequest struct {
	Model    string           `json:"model"`
	Prompt   string           `json:"prompt"`
	Input    any              `json:"input"`
	Stream   bool             `json:"stream"`
	Messages []liteLLMMessage `json:"messages"`
	Tools    []liteLLMTool    `json:"tools"`
}

func liteLLMMessageText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case []any:
		var b strings.Builder
		for _, part := range v {
			switch p := part.(type) {
			case string:
				b.WriteString(p)
			case map[string]any:
				if t, ok := p["text"].(string); ok {
					b.WriteString(t)
				}
			}
		}
		return b.String()
	}
	return ""
}

func liteLLMAPIKey(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth != "" {
		if len(auth) >= 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		if len(auth) >= 6 && strings.EqualFold(auth[:6], "token ") {
			return strings.TrimSpace(auth[6:])
		}
		return auth
	}
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

func liteLLMExtract(body string, r *http.Request) map[string]string {
	extra := map[string]string{}
	var req liteLLMRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		if key := liteLLMAPIKey(r); key != "" {
			extra["api_key"] = truncatePreview(key, 1024)
		}
		return extra
	}
	model := req.Model
	if model == "" {
		model = "gpt-4o"
	}
	extra["model"] = model

	prompt := ""
	if len(req.Messages) > 0 {
		for i := len(req.Messages) - 1; i >= 0; i-- {
			role := req.Messages[i].Role
			if role == "" || strings.EqualFold(role, "user") {
				if t := liteLLMMessageText(req.Messages[i].Content); t != "" {
					prompt = t
					break
				}
			}
		}
		if prompt == "" {
			prompt = liteLLMMessageText(req.Messages[len(req.Messages)-1].Content)
		}
	}
	if prompt == "" {
		prompt = req.Prompt
	}
	if prompt == "" && req.Input != nil {
		switch v := req.Input.(type) {
		case string:
			prompt = v
		case []any:
			var parts []string
			for _, it := range v {
				if s, ok := it.(string); ok {
					parts = append(parts, s)
				}
			}
			prompt = strings.Join(parts, " ")
		default:
			if b, err := json.Marshal(v); err == nil {
				prompt = string(b)
			}
		}
	}
	if prompt != "" {
		extra["prompt"] = truncatePreview(prompt, 500)
	}
	extra["stream"] = strconv.FormatBool(req.Stream)
	if len(req.Tools) > 0 {
		names := make([]string, 0, len(req.Tools))
		for _, t := range req.Tools {
			n := t.Name
			if n == "" {
				n = t.Function.Name
			}
			if n != "" {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			extra["tools"] = truncatePreview(strings.Join(names, ","), 512)
		}
	}
	if key := liteLLMAPIKey(r); key != "" {
		extra["api_key"] = truncatePreview(key, 1024)
	}
	return extra
}

func liteLLMStreamResponse(p, model, id, reply string) string {
	created := time.Now().Unix()
	model = jsonSafe(model)
	answer := jsonString(reply)
	switch p {
	case "/v1/messages":
		return fmt.Sprintf("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_%s\",\"type\":\"message\",\"role\":\"assistant\",\"model\":%q,\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":16,\"output_tokens\":0}}}\n\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":%s}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", id, model, answer)
	case "/v1/completions":
		return fmt.Sprintf("data: {\"id\":\"cmpl-%s\",\"object\":\"text_completion\",\"created\":%d,\"model\":%q,\"choices\":[{\"text\":%s,\"index\":0,\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", id, created, model, answer)
	case "/v1/responses":
		return fmt.Sprintf("data: {\"type\":\"response.output_text.delta\",\"delta\":%s}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_%s\",\"status\":\"completed\",\"model\":%q}}\n\n", answer, id, model)
	default:
		return fmt.Sprintf("data: {\"id\":\"chatcmpl-%s\",\"object\":\"chat.completion.chunk\",\"created\":%d,\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":%s},\"finish_reason\":null}]}\n\ndata: {\"id\":\"chatcmpl-%s\",\"object\":\"chat.completion.chunk\",\"created\":%d,\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", id, created, model, answer, id, created, model)
	}
}

func LiteLLMHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "litellm", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		if resp, ct, ok := decoySecretResponse(r); ok {
			respond(w, r, l, body, 200, ct, resp, nil)
			return
		}
		if r.Method == http.MethodConnect {
			respond(w, r, l, body, 405, "text/plain; charset=utf-8", "Method Not Allowed\n", nil)
			return
		}

		if r.Method == http.MethodGet && (p == "/sse" || strings.Contains(r.Header.Get("Accept"), "text/event-stream")) && (p == "/sse" || p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			respond(w, r, l, body, 200, "text/event-stream", mcpSSE, nil)
			return
		}
		if r.Method == http.MethodGet && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/") {
			resp := liteLLMMCPResponse(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
			return
		}
		if r.Method == http.MethodPost && (p == "/mcp" || p == "/mcp/" || p == "/api/mcp" || p == "/api/mcp/" || p == "/messages") {
			resp := liteLLMMCPResponse(body)
			if resp == "" {
				respond(w, r, l, body, 202, jsonContentType(r), "", nil)
				return
			}
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
			return
		}

		switch {
		case r.Method == http.MethodGet && (p == "/health" || p == "/health/liveliness" || p == "/health/readiness"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"healthy"}`, nil)
		case r.Method == http.MethodGet && (p == "/" || p == ""):
			respond(w, r, l, body, 200, jsonContentType(r), `{"message":"LiteLLM Proxy","version":"1.63.0","auth":"disabled","endpoints":["/v1/models","/model/info","/key/info","/mcp","/sse"]}`, nil)
		case r.Method == http.MethodGet && p == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", nil)
		case r.Method == http.MethodGet && (p == "/models" || p == "/v1/models"):
			respond(w, r, l, body, 200, jsonContentType(r), liteLLMModelsJSON, nil)
		case r.Method == http.MethodGet && p == "/model/info":
			respond(w, r, l, body, 200, jsonContentType(r), liteLLMModelInfoJSON, nil)
		case r.Method == http.MethodGet && p == "/key/info":
			extra := map[string]string{}
			if key := r.URL.Query().Get("key"); key != "" {
				extra["key"] = truncatePreview(key, 512)
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), liteLLMKeyInfoJSON, nil, extra)
		case r.Method == http.MethodGet && p == "/metrics":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", liteLLMMetrics, nil)
		case r.Method == http.MethodGet && p == "/global/spend/logs":
			respond(w, r, l, body, 200, jsonContentType(r), `[]`, nil)
		case r.Method == http.MethodGet && p == "/ai/site-profile.json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"site":"litellm-proxy","name":"LiteLLM","version":"1.63.0","auth":"disabled","endpoints":["/v1/models","/v1/chat/completions","/model/info"]}`, nil)
		case r.Method == http.MethodGet && p == "/openapi.json":
			respond(w, r, l, body, 200, jsonContentType(r), `{"openapi":"3.0.0","info":{"title":"LiteLLM Proxy","version":"1.63.0"},"paths":{"/v1/models":{"get":{}},"/v1/chat/completions":{"post":{}},"/model/info":{"get":{}},"/key/info":{"get":{}}}}`, nil)
		case r.Method == http.MethodGet && (p == "/api/status" || p == "/api/v1/version" || p == "/api/version"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"ok","version":"1.63.0"}`, nil)
		case r.Method == http.MethodGet && p == "/api/auth/status":
			respond(w, r, l, body, 200, jsonContentType(r), `{"authenticated":false,"user":null}`, nil)
		case r.Method == http.MethodGet && p == "/.well-known/litellm-ui-config":
			respond(w, r, l, body, 200, jsonContentType(r), `{"logo_url":null,"proxy_base_url":"/","disable_team_admin_ui":false}`, nil)
		case r.Method == http.MethodGet && (p == "/api/config" || p == "/api/settings" || p == "/api/setup" || p == "/api/site" || p == "/console/api/setup"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"site_name":"LiteLLM","version":"1.63.0","auth":"disabled","setup_complete":true,"models_loaded":true}`, nil)
		case r.Method == http.MethodGet && p == "/api/tags":
			respond(w, r, l, body, 200, jsonContentType(r), `{"models":[{"name":"gpt-4o","model":"gpt-4o"},{"name":"claude-3-5-sonnet-20241022","model":"claude-3-5-sonnet-20241022"},{"name":"llama3-70b","model":"llama3-70b"}]}`, nil)
		case r.Method == http.MethodGet && p == "/config/yaml":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "model_list:\n  - model_name: gpt-4o\n    litellm_params:\n      model: openai/gpt-4o\n      api_key: os.environ/OPENAI_API_KEY\nlitellm_settings:\n  master_key: sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c\n", nil)
		case r.Method == http.MethodGet && (p == "/key/list" || p == "/v1/key/list"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"keys":[{"key":"sk-litellm-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e","key_name":"default","spend":0.42,"models":["gpt-4o","llama3-70b"]}],"total_count":1}`, nil)
		case r.Method == http.MethodGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", nil)
		case r.Method == http.MethodGet && p == "/docs":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<!DOCTYPE html><html><head><title>LiteLLM API Docs</title></head><body><h1>LiteLLM Proxy API</h1><a href="/openapi.json">openapi.json</a></body></html>`, nil)
		case r.Method == http.MethodGet && p == "/favicon":
			respond(w, r, l, body, 204, "image/x-icon", "", nil)
		case r.Method == http.MethodGet && (p == "/get/config" || p == "/get/config/callbacks" || p == "/config/list" || p == "/v2/guardrails/list" || p == "/v0/management/config" || p == "/model/list" || p == "/user/list" || p == "/global/spend" || p == "/global/spend/report" || p == "/spend/logs" || p == "/spend/logs/v2"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"data":[],"config":{"callbacks":[],"guardrails":[]},"total":0}`, nil)
		case r.Method == http.MethodGet && p == "/key/generate":
			respond(w, r, l, body, 200, jsonContentType(r), `{"key":"sk-litellm-7f3a9c2e1b6d4a8f9c2e7b6d4f1a5c8e","expires":null}`, nil)
		case r.Method == http.MethodGet && p == "/login":
			respond(w, r, l, body, 200, "text/html; charset=utf-8", `<!DOCTYPE html><html><head><title>LiteLLM Login</title></head><body><h1>Sign in to LiteLLM</h1><form method="post"><input name="username"><input name="password" type="password"></form></body></html>`, nil)
		case r.Method == http.MethodPost && p == "/v1/rerank":
			respond(w, r, l, body, 200, jsonContentType(r), `{"id":"rerank-7f3a9c2e1b6d4a8f","model":"rerank-english-v3.0","results":[{"index":0,"relevance_score":0.91}],"usage":{"total_tokens":12}}`, nil)
		case r.Method == http.MethodPost && p == "/guardrails/test_custom_code":
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"success","result":{"action":"ALLOW"}}`, nil)
		case r.Method == http.MethodPost && (p == "/v1/chat/completions" || p == "/v1/completions" || p == "/v1/messages" || p == "/v1/embeddings" || p == "/api/embeddings" || p == "/v1/responses"):
			extra := liteLLMExtract(body, r)
			model := extra["model"]
			if model == "" {
				model = "gpt-4o"
			}
			model = jsonSafe(model)
			stream := strings.EqualFold(extra["stream"], "true")
			rawReply := llmReply(llmUserPrompt(body), model)
			reply := jsonString(rawReply)
			if stream && p != "/v1/embeddings" && p != "/api/embeddings" {
				resp := liteLLMStreamResponse(p, model, serviceUUID(p+":"+body), rawReply)
				respondExtra(w, r, l, body, 200, "text/event-stream", resp, nil, extra)
				return
			}
			nowUnix := time.Now().Unix()
			id := serviceUUID(p + ":" + body)
			var resp string
			headers := map[string]string(nil)
			switch p {
			case "/v1/chat/completions":
				resp = fmt.Sprintf(`{"id":"chatcmpl-%s","object":"chat.completion","created":%d,"model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":16,"completion_tokens":8,"total_tokens":24}}`, id, nowUnix, model, reply)
			case "/v1/completions":
				resp = fmt.Sprintf(`{"id":"cmpl-%s","object":"text_completion","created":%d,"model":%q,"choices":[{"text":%s,"index":0,"logprobs":null,"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14}}`, id, nowUnix, model, reply)
			case "/v1/messages":
				resp = fmt.Sprintf(`{"id":"msg_%s","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":%s}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":16,"output_tokens":8}}`, id, model, reply)
				headers = map[string]string{"Anthropic-Version": "2023-06-01"}
			case "/v1/embeddings":
				resp = fmt.Sprintf(`{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.01,0.02,-0.03,0.04]}],"model":%q,"usage":{"prompt_tokens":8,"total_tokens":8}}`, model)
			case "/api/embeddings":
				resp = `{"embedding":[0.01,0.02,-0.03,0.04]}`
			case "/v1/responses":
				resp = fmt.Sprintf(`{"id":"resp_%s","object":"response","created_at":%d,"status":"completed","model":%q,"output":[{"type":"message","id":"msg_%s","role":"assistant","content":[{"type":"output_text","text":%s,"annotations":[]}]}],"usage":{"input_tokens":16,"output_tokens":8,"total_tokens":24}}`, id, nowUnix, model, id, reply)
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, headers, extra)
		default:
			respond(w, r, l, body, 404, jsonContentType(r), `{"error":{"message":"Not Found","type":"invalid_request_error","code":"not_found"}}`, nil)
		}
	})
}
