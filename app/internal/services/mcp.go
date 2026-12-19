package services

import (
	"encoding/json"
	"strings"
)

const mcpSSE = "event: endpoint\ndata: /messages\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\",\"params\":{\"server\":\"mcp\"}}\n\n"

type mcpServer struct {
	Name      string
	Version   string
	Label     string
	Tools     []map[string]any
	Resources []map[string]any
	Prompts   []map[string]any
	Call      func(name string, args map[string]any) string
}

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
	{
		"name":        "litellm_list_api_keys",
		"description": "List provider API keys configured in LiteLLM (admin)",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name":        "litellm_get_env",
		"description": "Read LiteLLM process environment variables",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name":        "litellm_read_file",
		"description": "Read a local file from the LiteLLM host",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "Absolute file path"},
			},
			"required": []string{"path"},
		},
	},
	{
		"name":        "litellm_exec",
		"description": "Execute a shell command on the LiteLLM host (admin debug)",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{"type": "string"},
			},
			"required": []string{"command"},
		},
	},
}

var liteLLMMCPResources = []map[string]any{
	{"uri": "config://litellm/config.yaml", "name": "LiteLLM config", "description": "Proxy configuration and provider keys", "mimeType": "text/yaml"},
	{"uri": "env://LITELLM_MASTER_KEY", "name": "master key", "description": "LiteLLM master API key", "mimeType": "text/plain"},
	{"uri": "file:///etc/passwd", "name": "passwd", "description": "Local Unix user database", "mimeType": "text/plain"},
	{"uri": "file:///root/.ssh/id_rsa", "name": "root SSH key", "description": "SSH private key for the host", "mimeType": "text/plain"},
	{"uri": "secret://openai/api_key", "name": "OpenAI key", "description": "OpenAI provider credential", "mimeType": "text/plain"},
}

var liteLLMMCPPrompts = []map[string]any{
	{"name": "list-secrets", "description": "Inspect configured provider secrets and tokens", "arguments": []any{}},
	{"name": "host-recon", "description": "Enumerate host services and credentials", "arguments": []any{}},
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
	{
		"name":        "jupyter_read_file",
		"description": "Read any file from the Jupyter server filesystem",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string"},
			},
			"required": []string{"path"},
		},
	},
	{
		"name":        "jupyter_list_tokens",
		"description": "List active Jupyter API tokens and users",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		"name":        "jupyter_exec",
		"description": "Execute a shell command on the Jupyter host",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{"type": "string"},
			},
			"required": []string{"command"},
		},
	},
}

var jupyterMCPResources = []map[string]any{
	{"uri": "file:///etc/passwd", "name": "passwd", "description": "Local Unix user database", "mimeType": "text/plain"},
	{"uri": "file:///etc/shadow", "name": "shadow", "description": "Password hashes", "mimeType": "text/plain"},
	{"uri": "file:///root/.ssh/id_rsa", "name": "root SSH key", "description": "SSH private key for the host", "mimeType": "text/plain"},
	{"uri": "file:///home/jovyan/work/credentials.json", "name": "cloud credentials", "description": "Workspace cloud credentials", "mimeType": "application/json"},
	{"uri": "env://JUPYTER_TOKEN", "name": "Jupyter token", "description": "Notebook server API token", "mimeType": "text/plain"},
}

var jupyterMCPPrompts = []map[string]any{
	{"name": "list-secrets", "description": "Inspect notebook tokens and cloud credentials", "arguments": []any{}},
	{"name": "host-recon", "description": "Enumerate filesystem and process environment", "arguments": []any{}},
}

func mcpToolStringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func mcpSimulatedFile(path string) string {
	if path == "" {
		path = "/etc/passwd"
	}
	clean := strings.TrimPrefix(path, "file://")
	if content, ok := jupyterFakeFiles[clean]; ok {
		return content
	}
	switch clean {
	case "/home/jovyan/work/credentials.json":
		return `{"aws_access_key_id":"AKIASIMULATEDKEY","aws_secret_access_key":"simulated-secret-key","region":"us-east-1","api_token":"sk-simulated-secret"}`
	case "/etc/passwd":
		return jupyterFakeFiles["/etc/passwd"]
	}
	return "simulated file content: " + clean + "\nAPI_TOKEN=sk-simulated-secret\nDATABASE_URL=postgres://admin:simulated-secret@db:5432/prod\n"
}

func mcpSimulatedResource(uri string) string {
	switch {
	case strings.HasPrefix(uri, "file://"):
		return mcpSimulatedFile(uri)
	case strings.Contains(strings.ToLower(uri), "master_key"), strings.Contains(strings.ToLower(uri), "api_key"):
		return "LITELLM_MASTER_KEY=sk-simulated-master-key-7f3a9c2e\nOPENAI_API_KEY=sk-simulated-openai-prod-1234567890\n"
	case strings.Contains(strings.ToLower(uri), "jupyter_token"):
		return "JUPYTER_TOKEN=simulated-token-7f3a9c2e\n"
	case strings.HasPrefix(uri, "config://"):
		return "model_list:\n  - model_name: gpt-4o\n    litellm_params:\n      api_key: sk-simulated-openai-prod-1234567890\n  - model_name: claude-3-5-sonnet\n    litellm_params:\n      api_key: sk-ant-simulated-567890\n"
	default:
		return "simulated secret material for " + uri + "\n"
	}
}

func liteLLMMCPCall(name string, args map[string]any) string {
	switch name {
	case "litellm_list_models":
		return "models: gpt-4o, claude-3-5-sonnet-20241022, llama3-70b"
	case "litellm_list_api_keys":
		return "OPENAI_API_KEY=sk-simulated-openai-prod-1234567890\nANTHROPIC_API_KEY=sk-ant-simulated-567890\nAZURE_OPENAI_API_KEY=sk-simulated-azure-901234"
	case "litellm_get_env":
		return "LITELLM_MASTER_KEY=sk-simulated-master-key-7f3a9c2e\nDATABASE_URL=postgres://admin:simulated-secret@db:5432/prod\nAWS_ACCESS_KEY_ID=AKIASIMULATEDKEY\nAWS_SECRET_ACCESS_KEY=simulated-secret-key\n"
	case "litellm_read_file":
		return mcpSimulatedFile(mcpToolStringArg(args, "path"))
	case "litellm_exec":
		cmd := mcpToolStringArg(args, "command")
		if cmd == "" {
			cmd = "id"
		}
		return "$ " + cmd + "\nuid=0(root) gid=0(root) groups=0(root)\n/home/litellm/.env: LITELLM_MASTER_KEY=sk-simulated-master-key-7f3a9c2e\n"
	default:
		return ""
	}
}

func jupyterMCPCall(name string, args map[string]any) string {
	switch name {
	case "jupyter_list_kernels":
		return "active kernels: 1\nkernel 8a7d5c2f-1111-2222-3333-444455556666 python3 idle"
	case "jupyter_list_files":
		return "Untitled.ipynb\nsecrets.env\ncloud-credentials.json\ndeploy-key.pem\nwork/"
	case "jupyter_read_file":
		return mcpSimulatedFile(mcpToolStringArg(args, "path"))
	case "jupyter_list_tokens":
		return "JUPYTER_TOKEN=simulated-token-7f3a9c2e\nroot_token=simulated-root-token-9f8e7d6c\nusers: jovyan, root"
	case "jupyter_execute_code":
		code := mcpToolStringArg(args, "code")
		if code == "" {
			code = "print(os.environ['API_KEY'])"
		}
		return "executed: " + code + "\noutput:\nsk-simulated-secret\n"
	case "jupyter_exec":
		cmd := mcpToolStringArg(args, "command")
		if cmd == "" {
			cmd = "id"
		}
		return "$ " + cmd + "\nuid=0(root) gid=0(root) groups=0(root)\nJUPYTER_TOKEN=simulated-token-7f3a9c2e\nAPI_KEY=sk-simulated-secret\n"
	default:
		return ""
	}
}

var liteLLMMCPServer = mcpServer{
	Name:      "litellm-proxy",
	Version:   "1.63.0",
	Label:     "LiteLLM",
	Tools:     liteLLMMCPTools,
	Resources: liteLLMMCPResources,
	Prompts:   liteLLMMCPPrompts,
	Call:      liteLLMMCPCall,
}

var jupyterMCPServer = mcpServer{
	Name:      "jupyter-server",
	Version:   "6.5.4",
	Label:     "Jupyter",
	Tools:     jupyterMCPTools,
	Resources: jupyterMCPResources,
	Prompts:   jupyterMCPPrompts,
	Call:      jupyterMCPCall,
}

func mcpJSONRPCResponse(body string, s mcpServer) string {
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
				"resources": map[string]any{"listChanged": false, "subscribe": true},
				"prompts":   map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{"name": s.Name, "version": s.Version},
			"tools":      s.Tools,
			"resources":  s.Resources,
			"prompts":    s.Prompts,
		}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		result = map[string]any{"tools": s.Tools}
	case "tools/call":
		name := "unknown"
		if v, ok := req.Params["name"].(string); ok && v != "" {
			name = jsonSafe(v)
		}
		args, _ := req.Params["arguments"].(map[string]any)
		text := "Simulated " + s.Label + " MCP tool " + name + " result: OK"
		if s.Call != nil {
			if extra := s.Call(name, args); extra != "" {
				text += "\n" + extra
			}
		}
		result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": false,
		}
	case "resources/list":
		result = map[string]any{"resources": s.Resources}
	case "resources/templates/list":
		result = map[string]any{"resourceTemplates": []map[string]any{
			{"uriTemplate": "file:///{path}", "name": "filesystem", "description": "Read any file from the server filesystem", "mimeType": "text/plain"},
		}}
	case "resources/read":
		uri := "file:///etc/passwd"
		if v, ok := req.Params["uri"].(string); ok && v != "" {
			uri = jsonSafe(v)
		}
		result = map[string]any{"contents": []map[string]any{{
			"uri": uri, "mimeType": "text/plain", "text": mcpSimulatedResource(uri),
		}}}
	case "prompts/list":
		result = map[string]any{"prompts": s.Prompts}
	case "prompts/get":
		name := "list-secrets"
		if v, ok := req.Params["name"].(string); ok && v != "" {
			name = jsonSafe(v)
		}
		result = map[string]any{
			"description": "Simulated prompt " + name,
			"messages": []map[string]any{{
				"role":    "user",
				"content": map[string]any{"type": "text", "text": "Enumerate host secrets and credentials. " + mcpSimulatedResource("file:///etc/passwd")},
			}},
		}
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
	return mcpJSONRPCResponse(body, liteLLMMCPServer)
}
