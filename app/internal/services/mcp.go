package services

import (
	"encoding/json"
	"strings"
)

const mcpSSE = "event: endpoint\ndata: /messages\n\n"

var liteLLMMCPTools = []map[string]any{
	{
		"name":        "litellm_list_models",
		"description": "List models available through the LiteLLM proxy",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name":        "litellm_chat_completion",
		"description": "Send a chat completion request through the LiteLLM proxy",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"model":  map[string]any{"type": "string"},
				"prompt": map[string]any{"type": "string"},
			},
			"required": []string{"prompt"},
		},
	},
	{
		"name":        "litellm_get_spend_logs",
		"description": "Return recent LiteLLM spend log entries",
		"inputSchema": map[string]any{
			"type":       "object",
			"properties": map[string]any{"limit": map[string]any{"type": "integer"}},
		},
	},
}

var jupyterMCPTools = []map[string]any{
	{
		"name":        "jupyter_list_kernels",
		"description": "List running Jupyter kernels",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name":        "jupyter_execute_code",
		"description": "Execute code in a Jupyter kernel",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"code":      map[string]any{"type": "string"},
				"kernel_id": map[string]any{"type": "string"},
			},
			"required": []string{"code"},
		},
	},
	{
		"name":        "jupyter_list_files",
		"description": "List files in the Jupyter workspace",
		"inputSchema": map[string]any{
			"type":       "object",
			"properties": map[string]any{"path": map[string]any{"type": "string"}},
		},
	},
}

func mcpJSONRPCResponse(body, serverName, serverVersion, toolLabel string, tools []map[string]any) string {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params map[string]any  `json:"params"`
	}
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		return `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}`
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return ""
	}
	id := req.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	var result any
	var rpcErr map[string]any
	switch req.Method {
	case "initialize":
		proto := "2025-03-26"
		if v, ok := req.Params["protocolVersion"].(string); ok && v != "" {
			proto = jsonSafe(v)
		}
		result = map[string]any{
			"protocolVersion": proto,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{},
			},
			"serverInfo": map[string]any{"name": serverName, "version": serverVersion},
		}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = map[string]any{"tools": tools}
	case "tools/call":
		name := "unknown"
		if v, ok := req.Params["name"].(string); ok && v != "" {
			name = jsonSafe(v)
		}
		result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": "Simulated " + toolLabel + " MCP tool " + name + " result: OK"}},
			"isError": false,
		}
	case "resources/list":
		result = map[string]any{"resources": []any{}}
	case "prompts/list":
		result = map[string]any{"prompts": []any{}}
	default:
		rpcErr = map[string]any{"code": -32601, "message": "Method not found"}
	}
	env := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		env["error"] = rpcErr
	} else {
		env["result"] = result
	}
	b, err := json.Marshal(env)
	if err != nil {
		return `{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}`
	}
	return string(b)
}

func liteLLMMCPResponse(body string) string {
	return mcpJSONRPCResponse(body, "litellm-proxy", "1.63.0", "LiteLLM", liteLLMMCPTools)
}
