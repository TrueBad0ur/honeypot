package services

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

func astraAuthExtra(body string) map[string]string {
	out := map[string]string{}
	var m map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &m) == nil {
		for _, k := range []string{"email", "username", "password", "name", "token", "api_key"} {
			if v, ok := m[k].(string); ok && v != "" {
				out[k] = truncatePreview(v, 512)
			}
		}
	}
	if len(out) == 0 && body != "" {
		if vals, err := url.ParseQuery(strings.TrimSpace(body)); err == nil {
			for _, k := range []string{"email", "username", "password", "name", "token", "api_key"} {
				if v := vals.Get(k); v != "" {
					out[k] = truncatePreview(v, 512)
				}
			}
		}
	}
	return out
}

func astraAuthToken() string {
	return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhc3RyYS1hZG1pbiIsInJvbGUiOiJhZG1pbiJ9." + randomConnID()
}

func astraAuthUserJSON(body string) string {
	email := "admin@astra.local"
	name := "admin"
	var m map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &m) == nil {
		if v, ok := m["email"].(string); ok && v != "" {
			email = v
		}
		if v, ok := m["name"].(string); ok && v != "" {
			name = v
		}
		if v, ok := m["username"].(string); ok && v != "" && name == "admin" {
			name = v
		}
	}
	return fmt.Sprintf(`{"token":%q,"token_type":"Bearer","expires_at":%q,"id":"astra-admin","email":%q,"name":%q,"username":%q,"role":"admin","profile_image_url":"/user.png","bio":null,"gender":null,"date_of_birth":null,"info":{},"settings":{},"status":"overloaded","model":%q}`, astraAuthToken(), time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339), email, name, name, astraModelName)
}

func astraSessionJSON(body string) string {
	email := "admin@astra.local"
	name := "admin"
	var m map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(body)), &m) == nil {
		if v, ok := m["email"].(string); ok && v != "" {
			email = v
		}
		if v, ok := m["name"].(string); ok && v != "" {
			name = v
		}
	}
	token := astraAuthToken()
	exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	return fmt.Sprintf(`{"session":{"id":"astra-session","userId":"astra-admin","expiresAt":%q,"token":%q,"ipAddress":"","userAgent":""},"user":{"id":"astra-admin","name":%q,"email":%q,"emailVerified":true,"image":null,"role":"admin"},"token":%q,"token_type":"Bearer","expires_at":%q,"id":"astra-admin","email":%q,"name":%q,"profile_image_url":"/user.png","bio":null,"gender":null,"date_of_birth":null,"info":{},"settings":{},"status":"overloaded","model":%q}`, exp, token, name, email, token, exp, email, name, astraModelName)
}

func astraConfigJSON() string {
	return fmt.Sprintf(`{"name":%q,"version":"6.3.0","default_locale":"en-US","features":{"auth":true,"auth_signup":true,"enable_signup":true,"enable_login_form":true,"enable_api_key":true,"web_search":true,"code_interpreter":true},"auth":{"enable_signup":true,"default_user_role":"admin","enable_api_key":true},"model":{"id":%q,"name":%q,"latest":true,"status":"overloaded","queue_depth":18432},"status":"overloaded","message":%q}`, astraModelName, astraModelID, astraModelName, astraBanner)
}

func astraVersionUpdatesJSON() string {
	return `{"current":"6.3.0","latest":"6.3.0","status":"overloaded","update_available":false}`
}

func astraConnectJSON() string {
	return fmt.Sprintf(`{"ok":true,"connected":true,"model":%q,"model_id":%q,"status":"overloaded","overloaded":true,"endpoint":"/v1/chat/completions","message":%q}`, astraModelName, astraModelID, astraBanner)
}
