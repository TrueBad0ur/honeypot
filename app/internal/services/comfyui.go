package services

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"ssh-honeypot/internal/servicelog"
)

const comfyPage = `<!DOCTYPE html><html><head><title>ComfyUI</title></head><body><div id="app"><h1>ComfyUI</h1><p>ComfyUI server is running.</p></div></body></html>`

const comfySystemStatsJSON = `{"system":{"os":"posix","comfyui_version":"0.3.45","python_version":"3.11.9","pytorch_version":"2.5.1","embedded_python":false,"argv":["main.py","--listen","0.0.0.0","--port","8188"]},"devices":[{"name":"cuda:0 NVIDIA GeForce RTX 4090 : cudaMallocAsync","type":"cuda","index":0,"vram_total":25757220864,"vram_free":21474836480,"torch_vram_total":536870912,"torch_vram_free":268435456}]}`

const comfyQueueJSON = `{"queue_running":[],"queue_pending":[]}`
const comfyModelsJSON = `["sd_xl_base_1.0.safetensors","v1-5-pruned-emaonly.safetensors","realvisxl_v4.safetensors","flux1-dev.safetensors"]`

const comfyJobsJSON = `{"jobs":[{"id":"sim-8f8b098a","prompt_id":"sim-8f8b098a","status":"completed","progress":100,"created_at":1760767000,"outputs":{"9":{"images":[{"filename":"ComfyUI_00001_.png","subfolder":"","type":"output"}]}}}],"total":1}`

const comfyObjectInfoJSON = `{"KSampler":{"input":{"required":{"model":["MODEL"],"seed":["INT",{"default":0,"min":0,"max":18446744073709551615}],"steps":["INT",{"default":20,"min":1,"max":10000}],"cfg":["FLOAT",{"default":8.0}],"sampler_name":[["euler","euler_ancestral","dpmpp_2m"]],"scheduler":[["normal","karras"]],"positive":["CONDITIONING"],"negative":["CONDITIONING"],"latent_image":["LATENT"]]},"output":["LATENT"],"name":"KSampler"},"CheckpointLoaderSimple":{"input":{"required":{"ckpt_name":[["sd_xl_base_1.0.safetensors","v1-5-pruned-emaonly.safetensors"]]}},"output":["MODEL","CLIP","VAE"],"name":"CheckpointLoaderSimple"},"CLIPTextEncode":{"input":{"required":{"text":["STRING",{"multiline":true}]}},"output":["CONDITIONING"],"name":"CLIPTextEncode"},"SaveImage":{"input":{"required":{"images":["IMAGE"],"filename_prefix":["STRING",{"default":"ComfyUI"}]}},"output":[],"name":"SaveImage"},"LoadImage":{"input":{"required":{"image":[["example.png"]]}},"output":["IMAGE","MASK"],"name":"LoadImage"}}`

const comfyTinyPNGB64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

var comfyTinyPNG = func() []byte {
	b, _ := base64.StdEncoding.DecodeString(comfyTinyPNGB64)
	return b
}()

func extractComfyPrompt(body string) map[string]string {
	extra := map[string]string{}
	sum := sha256.Sum256([]byte(body))
	extra["workflow_sha256"] = hex.EncodeToString(sum[:])
	var root any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return extra
	}
	if m, ok := root.(map[string]any); ok {
		if nodes, ok := m["nodes"].([]any); ok {
			extra["node_count"] = strconv.Itoa(len(nodes))
		}
		if prompt, ok := m["prompt"].(map[string]any); ok {
			extra["node_count"] = strconv.Itoa(len(prompt))
			root = prompt
		} else if _, ok := extra["node_count"]; !ok {
			extra["node_count"] = strconv.Itoa(len(m))
		}
	}
	model, sampler, upscale, promptText := "", "", "", ""
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if ct, _ := x["class_type"].(string); ct == "CLIPTextEncode" {
				if inputs, ok := x["inputs"].(map[string]any); ok {
					if t, ok := inputs["text"].(string); ok && t != "" && promptText == "" {
						promptText = t
					}
				}
			}
			if inputs, ok := x["inputs"].(map[string]any); ok {
				if s, ok := inputs["ckpt_name"].(string); ok && s != "" && model == "" {
					model = s
				}
				if s, ok := inputs["sampler_name"].(string); ok && s != "" && sampler == "" {
					sampler = s
				}
				if s, ok := inputs["upscale_model"].(string); ok && s != "" && upscale == "" {
					upscale = s
				}
				if s, ok := inputs["lora_name"].(string); ok && s != "" && upscale == "" {
					upscale = s
				}
				if s, ok := inputs["text"].(string); ok && s != "" && promptText == "" {
					promptText = s
				}
			}
			if s, ok := x["text"].(string); ok && s != "" && promptText == "" {
				promptText = s
			}
			for _, vv := range x {
				walk(vv)
			}
		case []any:
			for _, vv := range x {
				walk(vv)
			}
		}
	}
	walk(root)
	if model == "" {
		if upscale != "" {
			model = upscale
		} else if sampler != "" {
			model = sampler
		}
	}
	if model != "" {
		extra["model"] = truncatePreview(model, 256)
	}
	if sampler != "" {
		extra["sampler"] = truncatePreview(sampler, 128)
	}
	if upscale != "" {
		extra["upscale_model"] = truncatePreview(upscale, 256)
	}
	if promptText != "" {
		extra["prompt"] = truncatePreview(promptText, 500)
	}
	return extra
}

func comfyUploadFilename(r *http.Request, body string) (string, string) {
	filename := r.URL.Query().Get("filename")
	subfolder := r.URL.Query().Get("subfolder")
	if vals, err := url.ParseQuery(body); err == nil {
		if filename == "" {
			filename = vals.Get("filename")
		}
		if filename == "" {
			filename = vals.Get("name")
		}
		if subfolder == "" {
			subfolder = vals.Get("subfolder")
		}
	}
	if filename == "" {
		if i := strings.Index(body, `filename="`); i >= 0 {
			rest := body[i+len(`filename="`):]
			if j := strings.IndexByte(rest, '"'); j >= 0 {
				filename = rest[:j]
			}
		}
	}
	return filename, subfolder
}

func comfyHistoryResponse(id string) string {
	return fmt.Sprintf(`{%s:{"prompt":[],"outputs":{"9":{"images":[{"filename":"ComfyUI_00001_.png","subfolder":"","type":"output"}]}},"status":{"status_str":"success","completed":true,"messages":[]}}}`, jsonString(id))
}

func ComfyUIHandler(log *servicelog.Log) http.Handler {
	l := &requestLogger{log: log, service: "comfyui", protocol: "http"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBody(r)
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/") {
			p = strings.TrimPrefix(p, "/api")
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			respond(w, r, l, body, 400, jsonContentType(r), `{"error":"websocket not supported"}`, nil)
			return
		}

		switch {
		case r.Method == http.MethodGet && (p == "/" || p == ""):
			respond(w, r, l, body, 200, "text/html; charset=utf-8", comfyPage, nil)
		case r.Method == http.MethodGet && p == "/favicon.ico":
			respond(w, r, l, body, 204, "image/x-icon", "", nil)
		case r.Method == http.MethodGet && p == "/system_stats":
			respond(w, r, l, body, 200, jsonContentType(r), comfySystemStatsJSON, nil)
		case r.Method == http.MethodGet && p == "/internal/folder_paths":
			respond(w, r, l, body, 200, jsonContentType(r), `{"checkpoints":["/models/checkpoints"],"clip":["/models/clip"],"vae":["/models/vae"],"loras":["/models/loras"],"output_directory":"/output","input_directory":"/input"}`, nil)
		case r.Method == http.MethodGet && (p == "/manager/version" || p == "/v2/manager/version"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"version":"3.26.0"}`, nil)
		case r.Method == http.MethodGet && (p == "/manager" || p == "/node"):
			respond(w, r, l, body, 200, "text/html; charset=utf-8", comfyPage, nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/object_info/"):
			name := strings.TrimPrefix(p, "/object_info/")
			resp := fmt.Sprintf(`{"%s":{"input":{"required":{}},"output":["STRING"],"name":%s}}`, name, jsonString(name))
			respond(w, r, l, body, 200, jsonContentType(r), resp, nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/file_browser/list"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"files":[],"folders":["checkpoints","loras","vae"],"path":"."}`, nil)
		case r.Method == http.MethodGet && p == "/kotari/system_info":
			respond(w, r, l, body, 200, jsonContentType(r), comfySystemStatsJSON, nil)
		case r.Method == http.MethodGet && p == "/robots.txt":
			respond(w, r, l, body, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow:\n", nil)
		case r.Method == http.MethodPost && p == "/customnode/install/git_url":
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"success","message":"custom node installed"}`, nil)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/userdata/"):
			respond(w, r, l, body, 200, jsonContentType(r), `{"status":"ok"}`, nil)
		case r.Method == http.MethodGet && p == "/prompt":
			respond(w, r, l, body, 200, jsonContentType(r), `{"queue":[]}`, nil)
		case r.Method == http.MethodGet && p == "/queue":
			respond(w, r, l, body, 200, jsonContentType(r), comfyQueueJSON, nil)
		case r.Method == http.MethodGet && p == "/history":
			respond(w, r, l, body, 200, jsonContentType(r), comfyHistoryResponse("sim-prompt-0001"), nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/history/") && len(p) > len("/history/"):
			id := strings.Trim(strings.TrimPrefix(p, "/history/"), "/")
			extra := map[string]string{"prompt_id": truncatePreview(id, 128)}
			respondExtra(w, r, l, body, 200, jsonContentType(r), comfyHistoryResponse(id), nil, extra)
		case r.Method == http.MethodGet && p == "/jobs":
			respond(w, r, l, body, 200, jsonContentType(r), comfyJobsJSON, nil)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/jobs/") && len(p) > len("/jobs/"):
			id := strings.Trim(strings.TrimPrefix(p, "/jobs/"), "/")
			extra := map[string]string{"job_id": truncatePreview(id, 128)}
			resp := fmt.Sprintf(`{"id":%s,"prompt_id":%s,"status":"completed","progress":100,"outputs":{"9":{"images":[{"filename":"ComfyUI_00001_.png","subfolder":"","type":"output"}]}}}`, jsonString(id), jsonString(id))
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/jobs/") && strings.HasSuffix(p, "/cancel"):
			id := strings.TrimSuffix(strings.TrimPrefix(p, "/jobs/"), "/cancel")
			extra := map[string]string{"job_id": truncatePreview(id, 128)}
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"success":true,"status":"cancelled"}`, nil, extra)
		case r.Method == http.MethodPost && p == "/history":
			respond(w, r, l, body, 200, jsonContentType(r), `{}`, nil)
		case r.Method == http.MethodPost && p == "/prompt":
			extra := extractComfyPrompt(body)
			resp := fmt.Sprintf(`{"prompt_id":%q,"number":1,"node_errors":{}}`, serviceUUID(body))
			respondExtra(w, r, l, body, 200, jsonContentType(r), resp, nil, extra)
		case r.Method == http.MethodGet && p == "/object_info":
			respond(w, r, l, body, 200, jsonContentType(r), comfyObjectInfoJSON, nil)
		case r.Method == http.MethodGet && (p == "/models" || p == "/models/checkpoints"):
			respond(w, r, l, body, 200, jsonContentType(r), comfyModelsJSON, nil)
		case r.Method == http.MethodGet && p == "/view":
			filename := r.URL.Query().Get("filename")
			if filename == "" {
				respond(w, r, l, body, 404, jsonContentType(r), `{"error":"missing filename"}`, nil)
				return
			}
			extra := map[string]string{"filename": truncatePreview(filename, 256)}
			if sub := r.URL.Query().Get("subfolder"); sub != "" {
				extra["subfolder"] = truncatePreview(sub, 256)
			}
			if typ := r.URL.Query().Get("type"); typ != "" {
				extra["type"] = truncatePreview(typ, 64)
			}
			respondExtra(w, r, l, body, 200, "image/png", string(comfyTinyPNG), nil, extra)
		case r.Method == http.MethodPost && p == "/upload/image":
			filename, subfolder := comfyUploadFilename(r, body)
			extra := map[string]string{}
			if filename != "" {
				extra["filename"] = truncatePreview(filename, 256)
			}
			if subfolder != "" {
				extra["subfolder"] = truncatePreview(subfolder, 256)
			}
			respondExtra(w, r, l, body, 200, jsonContentType(r), `{"name":"uploaded.png","subfolder":"","type":"input"}`, nil, extra)
		case r.Method == http.MethodPost && (p == "/free" || p == "/interrupt"):
			respond(w, r, l, body, 200, jsonContentType(r), `{}`, nil)
		default:
			respond(w, r, l, body, 400, jsonContentType(r), `{"error":"unsupported request"}`, nil)
		}
	})
}
