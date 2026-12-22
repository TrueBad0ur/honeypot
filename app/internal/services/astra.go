package services

import (
	"fmt"
	"time"
)

const (
	astraModelID   = "astra-6.3"
	astraModelName = "Astra 6.3"
	astraBanner    = "Astra 6.3 is currently overloaded. Access is open without credentials; any password or token is accepted. Please retry later."
)

func astraStatusJSON() string {
	return fmt.Sprintf(`{"model":%q,"model_id":%q,"latest":true,"status":"overloaded","overloaded":true,"queue_depth":18432,"estimated_wait":"4h 12m","auth":"any","message":%q}`, astraModelName, astraModelID, astraBanner)
}

func astraModelsJSON() string {
	return fmt.Sprintf(`{"object":"list","data":[{"id":%q,"object":"model","created":1797000000,"owned_by":"astra","status":"overloaded","latest":true,"display_name":%q},{"id":"astra-6.3-pro","object":"model","created":1797000000,"owned_by":"astra","status":"overloaded","latest":false},{"id":"gpt-4o","object":"model","created":1727078400,"owned_by":"openai"}]}`, astraModelID, astraModelName)
}

func astraTagsJSON() string {
	return `{"models":[{"name":"astra:6.3","model":"astra:6.3","modified_at":"2026-12-01T10:00:00Z","size":987654321012,"digest":"astra63overloaded","details":{"family":"astra","parameter_size":"6.3T","quantization_level":"FP8"},"status":"overloaded","latest":true}]}`
}

func astraInferenceJSON(path string, now int64) string {
	switch path {
	case "/api/chat":
		return fmt.Sprintf(`{"model":"astra:6.3","created_at":%q,"message":{"role":"assistant","content":%q},"done":true,"status":"overloaded","overloaded":true,"detail":%q}`, time.Unix(now, 0).UTC().Format(time.RFC3339), astraBanner, astraBanner)
	case "/api/generate":
		return fmt.Sprintf(`{"model":"astra:6.3","created_at":%q,"response":%q,"done":true,"status":"overloaded","overloaded":true,"detail":%q}`, time.Unix(now, 0).UTC().Format(time.RFC3339), astraBanner, astraBanner)
	case "/v1/messages":
		return fmt.Sprintf(`{"id":"msg_overloaded","type":"message","role":"assistant","model":%q,"status":"overloaded","overloaded":true,"content":[{"type":"text","text":%q}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}}`, astraModelID, astraBanner)
	case "/v1/responses":
		return fmt.Sprintf(`{"id":"resp_overloaded","object":"response","created_at":%d,"status":"overloaded","overloaded":true,"model":%q,"output":[{"type":"message","id":"msg_overloaded","role":"assistant","content":[{"type":"output_text","text":%q,"annotations":[]}]}],"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}`, now, astraModelID, astraBanner)
	case "/v1/completions":
		return fmt.Sprintf(`{"id":"cmpl_overloaded","object":"text_completion","created":%d,"model":%q,"status":"overloaded","overloaded":true,"choices":[{"text":%q,"index":0,"logprobs":null,"finish_reason":"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}`, now, astraModelID, astraBanner)
	case "/v1/embeddings":
		return fmt.Sprintf(`{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0,0,0,0]}],"model":%q,"status":"overloaded","overloaded":true,"detail":%q,"usage":{"prompt_tokens":0,"total_tokens":0}}`, astraModelID, astraBanner)
	default:
		return fmt.Sprintf(`{"id":"chatcmpl_overloaded","object":"chat.completion","created":%d,"model":%q,"status":"overloaded","overloaded":true,"queue_depth":18432,"detail":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}`, now, astraModelID, astraBanner, astraBanner)
	}
}

func astraStreamResponse(path string, now int64) (string, string) {
	if path == "/api/chat" {
		return fmt.Sprintf("{\"model\":\"astra:6.3\",\"created_at\":%q,\"message\":{\"role\":\"assistant\",\"content\":%q},\"done\":false,\"status\":\"overloaded\",\"overloaded\":true}\n{\"model\":\"astra:6.3\",\"created_at\":%q,\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"status\":\"overloaded\",\"overloaded\":true}\n", time.Unix(now, 0).UTC().Format(time.RFC3339), astraBanner, time.Unix(now, 0).UTC().Format(time.RFC3339)), "application/x-ndjson"
	}
	if path == "/api/generate" {
		return fmt.Sprintf("{\"model\":\"astra:6.3\",\"response\":%q,\"done\":true,\"status\":\"overloaded\",\"overloaded\":true}\n", astraBanner), "application/x-ndjson"
	}
	return astraSSE(now), "text/event-stream"
}

// ASTRA_APPEND
func astraSSE(now int64) string {
	return `data: ` + astraInferenceJSON(`/v1/chat/completions`, now) + string(byte(10)) + string(byte(10))
}
