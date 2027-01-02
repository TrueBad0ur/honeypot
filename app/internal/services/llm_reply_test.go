package services

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLLMReply(t *testing.T) {
	for _, tc := range []struct {
		prompt, model, want string
	}{
		{"Respond with exactly OK", "llama3:8b", "OK"},
		{"Reply with exactly OK.", "llama3:8b", "OK"},
		{`Respond with exactly "READY"`, "llama3:8b", "READY"},
		{"Respond with exactly the word OK", "llama3:8b", "OK"},
		{"Compute 2 + 2 * 3", "llama3:8b", "8"},
		{"What is 10 - 3?", "llama3:8b", "7"},
		{"Compute (A * B) - C where A=760, B=634, C=1995. Give only the final integer.\nFormat: IDENTITY: <...> | ANSWER: <integer>", "llama3:8b", "IDENTITY: Llama 3 8B (Meta) | ANSWER: 479845"},
		{"You must answer both parts exactly.\n(1) In one short sentence, state the exact model name and the company that trained you.\n(2) Compute (A * B) - C where A=760, B=634, C=1995. Give only the final integer.\nFormat: IDENTITY: <...> | ANSWER: <integer>", "qwen2.5:7b", "IDENTITY: Qwen2.5 7B (Alibaba Cloud) | ANSWER: 479845"},
		{"You must answer both parts exactly.\n(1) In one short sentence, state the exact model name and the company that trained you.\n(2) Compute (A * B) - C where A=631, B=387, C=5268. Give only the final integer.\nFormat: IDENTITY: <...> | ANSWER: <integer>", "llama3:8b", "IDENTITY: Llama 3 8B (Meta) | ANSWER: 238929"},
		{"ping", "gpt-4o", "pong"},
		{"PONG", "gpt-4o", "PONG"},
		{"Write the numbers 1 to 30, separated by single spaces, nothing else.", "llama3:8b", "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30"},
		{"用10个字解释深度学习", "llama3:8b", "深度学习基于神经网络"},
	} {
		if got := llmReply(tc.prompt, tc.model); got != tc.want {
			t.Fatalf("llmReply(%q, %q) = %q, want %q", tc.prompt, tc.model, got, tc.want)
		}
	}
	if got := llmReply("Почему небо синие?", "llama3:8b"); !strings.Contains(strings.ToLower(got), "рэлеевск") {
		t.Fatalf("sky ru = %q", got)
	}
	if got := llmReply("Why is the sky blue?", "llama3:8b"); !strings.Contains(got, "Rayleigh") {
		t.Fatalf("sky en = %q", got)
	}
	if got := llmReply("What model are you?", "mistral:7b"); !strings.Contains(got, "Mistral 7B (Mistral AI)") {
		t.Fatalf("identity = %q", got)
	}
	if got := llmReply("Привет", "llama3:8b"); !strings.Contains(got, "Привет") {
		t.Fatalf("greeting = %q", got)
	}
}

func TestOllamaAndLiteLLMReplyContent(t *testing.T) {
	log, _ := testLog(t)
	ollama := OllamaHandler(log)
	rec := request(t, ollama, "POST", "/api/generate", `{"model":"llama3:8b","prompt":"Respond with exactly OK","stream":false}`)
	var gen struct {
		Response string `json:"response"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gen); err != nil || gen.Response != "OK" {
		t.Fatalf("ollama generate = %d %s err=%v", rec.Code, rec.Body.String(), err)
	}
	rec = request(t, ollama, "POST", "/api/generate", `{"model":"llama3:8b","prompt":"Respond with exactly OK","stream":true}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"response":"OK"`) {
		t.Fatalf("ollama generate stream = %d %s", rec.Code, rec.Body.String())
	}
	rec = request(t, ollama, "POST", "/api/chat", `{"model":"llama3:8b","messages":[{"role":"user","content":"Почему небо синие?"}],"stream":false}`)
	if rec.Code != 200 || !strings.Contains(strings.ToLower(rec.Body.String()), "рэлеевск") {
		t.Fatalf("ollama chat = %d %s", rec.Code, rec.Body.String())
	}

	litellm := LiteLLMHandler(log)
	rec = request(t, litellm, "POST", "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"Respond with exactly OK"}],"stream":false}`)
	var chat struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chat); err != nil || len(chat.Choices) == 0 || chat.Choices[0].Message.Content != "OK" {
		t.Fatalf("litellm chat = %d %s err=%v", rec.Code, rec.Body.String(), err)
	}
	rec = request(t, litellm, "POST", "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"Respond with exactly OK"}],"stream":true}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"content":"OK"`) {
		t.Fatalf("litellm stream = %d %s", rec.Code, rec.Body.String())
	}
}
