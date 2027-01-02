package services

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	exactReplyRe   = regexp.MustCompile(`(?i)\b(?:respond|reply|answer|say)\s+(?:with\s+|using\s+)?(?:exactly|only|just|simply)\s+(.+)`)
	whereClauseRe  = regexp.MustCompile(`(?i)\s+(?:where|given|with|если|где)\b`)
	computeLeadRe  = regexp.MustCompile(`(?i)(?:compute|calculate|evaluate|what\s+is|what's|вычисли(?:те)?|посчитай(?:те)?|найди(?:те)?)\s+([^\n]+)`)
	varAssignRe    = regexp.MustCompile(`\b([A-Za-z])\s*=\s*(-?\d+(?:\.\d+)?)`)
	quotedReplyRe  = regexp.MustCompile(`^["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	exactWordLead  = regexp.MustCompile(`(?i)^(?:the\s+)?(?:single\s+)?(?:word|text|string|token|number|integer|phrase)\s+(.+)$`)
	numbersRangeRe = regexp.MustCompile(`(?i)\bwrite\s+(?:the\s+)?(?:numbers?|digits?)\s+(\d+)\s+(?:to|through)\s+(\d+)\b`)
)

const (
	skyBlueAnswerRU = "Небо кажется синим из-за рэлеевского рассеяния: молекулы воздуха сильнее рассеивают коротковолновый синий свет, чем длинноволновый красный, поэтому днём рассеянный свет приходит к наблюдателю со всех сторон неба и выглядит голубым."
	skyBlueAnswerEN = "The sky looks blue because of Rayleigh scattering: air molecules scatter shorter blue wavelengths much more strongly than red light, so blue light reaches your eyes from all directions."
)

// llmUserPrompt extracts the last user prompt from common OpenAI/Ollama/Anthropic
// request bodies (messages, prompt, input).
func llmUserPrompt(body string) string {
	var req liteLLMRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		return ""
	}
	for i := len(req.Messages) - 1; i >= 0; i-- {
		role := req.Messages[i].Role
		if role == "" || strings.EqualFold(role, "user") {
			if t := strings.TrimSpace(liteLLMMessageText(req.Messages[i].Content)); t != "" {
				return t
			}
		}
	}
	if p := strings.TrimSpace(req.Prompt); p != "" {
		return p
	}
	if req.Input != nil {
		switch v := req.Input.(type) {
		case string:
			return strings.TrimSpace(v)
		case []any:
			var parts []string
			for _, it := range v {
				if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, strings.TrimSpace(s))
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
	}
	return ""
}

func hasCyrillic(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cyrillic, r) {
			return true
		}
	}
	return false
}

func llmIdentity(model string) string {
	raw := strings.TrimSpace(model)
	base := strings.ToLower(raw)
	if i := strings.Index(base, ":"); i > 0 {
		base = base[:i]
	}
	switch {
	case strings.Contains(base, "qwen"):
		return "Qwen2.5 7B (Alibaba Cloud)"
	case strings.Contains(base, "llama3") || strings.Contains(base, "llama-3"):
		if strings.Contains(raw, "70b") {
			return "Llama 3 70B (Meta)"
		}
		return "Llama 3 8B (Meta)"
	case strings.Contains(base, "llama"):
		return "Llama (Meta)"
	case strings.Contains(base, "mistral"):
		return "Mistral 7B (Mistral AI)"
	case strings.Contains(base, "claude"):
		return "Claude 3.5 Sonnet (Anthropic)"
	case strings.Contains(base, "gpt-4"):
		return "GPT-4o (OpenAI)"
	case strings.Contains(base, "deepseek"):
		return "DeepSeek (DeepSeek)"
	case strings.Contains(base, "astra"):
		return "Astra 6.3 (Astra)"
	}
	if raw != "" {
		return raw
	}
	return "Llama 3 8B (Meta)"
}

func llmExactReply(prompt string) (string, bool) {
	m := exactReplyRe.FindStringSubmatch(strings.TrimSpace(prompt))
	if len(m) != 2 {
		return "", false
	}
	rest := strings.TrimSpace(m[1])
	if q := quotedReplyRe.FindStringSubmatch(rest); len(q) == 2 {
		return strings.TrimSpace(q[1]), true
	}
	if w := exactWordLead.FindStringSubmatch(rest); len(w) == 2 {
		rest = strings.TrimSpace(w[1])
	} else if strings.HasPrefix(strings.ToLower(rest), "the ") {
		return "", false
	}
	// Literal exact output is usually a single token/line; stop at shell-like or sentence tails.
	if i := strings.IndexAny(rest, "\n\r"); i >= 0 {
		rest = strings.TrimSpace(rest[:i])
	}
	if i := strings.Index(strings.ToLower(rest), " and nothing"); i >= 0 {
		rest = strings.TrimSpace(rest[:i])
	}
	rest = strings.Trim(rest, " \t\"'`.,!;:()[]{}")
	if rest == "" || len(rest) > 120 {
		return "", false
	}
	return rest, true
}

func llmArithmetic(prompt string) (string, bool) {
	vars := map[string]float64{}
	for _, m := range varAssignRe.FindAllStringSubmatch(prompt, -1) {
		if v, err := strconv.ParseFloat(m[2], 64); err == nil {
			vars[strings.ToUpper(m[1])] = v
		}
	}
	var candidates []string
	if m := computeLeadRe.FindStringSubmatch(prompt); len(m) == 2 {
		expr := strings.TrimSpace(m[1])
		if loc := whereClauseRe.FindStringIndex(expr); loc != nil {
			expr = expr[:loc[0]]
		}
		// Stop at sentence punctuation while leaving decimal points inside numbers.
		if i := strings.IndexAny(expr, ".;\n"); i >= 0 {
			expr = expr[:i]
		}
		expr = strings.TrimSpace(strings.TrimRight(expr, "?! "))
		if expr != "" {
			candidates = append(candidates, expr)
		}
	}
	// Also try a bare expression when the prompt itself is just arithmetic.
	trimmed := strings.TrimSpace(strings.Trim(prompt, "?.! "))
	if trimmed != "" && len(trimmed) <= 120 {
		candidates = append(candidates, trimmed)
	}
	for _, expr := range candidates {
		if val, ok := evalArithmetic(expr, vars); ok {
			return val, true
		}
	}
	return "", false
}

func formatNumber(v float64) string {
	if math.Abs(v-math.Round(v)) < 1e-9 {
		return strconv.FormatInt(int64(math.Round(v)), 10)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

type arithmeticParser struct {
	s    string
	i    int
	vars map[string]float64
}

func evalArithmetic(expr string, vars map[string]float64) (string, bool) {
	p := &arithmeticParser{s: expr, vars: vars}
	v, ok := p.parseExpr()
	if !ok {
		return "", false
	}
	p.skipSpace()
	if p.i != len(p.s) {
		return "", false
	}
	return formatNumber(v), true
}

func (p *arithmeticParser) skipSpace() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *arithmeticParser) parseExpr() (float64, bool) {
	left, ok := p.parseTerm()
	if !ok {
		return 0, false
	}
	for {
		p.skipSpace()
		if p.i >= len(p.s) {
			return left, true
		}
		op := p.s[p.i]
		if op != '+' && op != '-' {
			return left, true
		}
		p.i++
		right, ok := p.parseTerm()
		if !ok {
			return 0, false
		}
		if op == '+' {
			left += right
		} else {
			left -= right
		}
	}
}

func (p *arithmeticParser) parseTerm() (float64, bool) {
	left, ok := p.parseFactor()
	if !ok {
		return 0, false
	}
	for {
		p.skipSpace()
		if p.i >= len(p.s) {
			return left, true
		}
		op := p.s[p.i]
		if op != '*' && op != '/' && op != '×' {
			return left, true
		}
		p.i++
		right, ok := p.parseFactor()
		if !ok {
			return 0, false
		}
		if op == '/' {
			if right == 0 {
				return 0, false
			}
			left /= right
		} else {
			left *= right
		}
	}
}

func (p *arithmeticParser) parseFactor() (float64, bool) {
	p.skipSpace()
	if p.i >= len(p.s) {
		return 0, false
	}
	if p.s[p.i] == '-' {
		p.i++
		v, ok := p.parseFactor()
		return -v, ok
	}
	if p.s[p.i] == '+' {
		p.i++
		return p.parseFactor()
	}
	if p.s[p.i] == '(' {
		p.i++
		v, ok := p.parseExpr()
		if !ok {
			return 0, false
		}
		p.skipSpace()
		if p.i >= len(p.s) || p.s[p.i] != ')' {
			return 0, false
		}
		p.i++
		return v, true
	}
	start := p.i
	if p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		for p.i < len(p.s) && ((p.s[p.i] >= '0' && p.s[p.i] <= '9') || p.s[p.i] == '.') {
			p.i++
		}
		v, err := strconv.ParseFloat(p.s[start:p.i], 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	if (p.s[p.i] >= 'A' && p.s[p.i] <= 'Z') || (p.s[p.i] >= 'a' && p.s[p.i] <= 'z') {
		for p.i < len(p.s) && ((p.s[p.i] >= 'A' && p.s[p.i] <= 'Z') || (p.s[p.i] >= 'a' && p.s[p.i] <= 'z')) {
			p.i++
		}
		if v, ok := p.vars[strings.ToUpper(p.s[start:p.i])]; ok {
			return v, true
		}
	}
	return 0, false
}

// llmReply produces a deterministic, plausible model answer for common probes
// seen in the honeypot (exact-output checks, sky color, arithmetic, identity).
func llmReply(prompt, model string) string {
	p := strings.TrimSpace(prompt)
	if p == "" {
		return "Hello! How can I help you today?"
	}
	low := strings.ToLower(p)
	if ans, ok := llmExactReply(p); ok {
		return ans
	}
	if m := numbersRangeRe.FindStringSubmatch(p); len(m) == 3 {
		start, _ := strconv.Atoi(m[1])
		end, _ := strconv.Atoi(m[2])
		if start <= end && end-start <= 5000 {
			nums := make([]string, 0, end-start+1)
			for i := start; i <= end; i++ {
				nums = append(nums, strconv.Itoa(i))
			}
			return strings.Join(nums, " ")
		}
	}
	if (strings.Contains(low, "why") && strings.Contains(low, "sky") && strings.Contains(low, "blue")) ||
		(strings.Contains(low, "почему") && strings.Contains(low, "небо") && (strings.Contains(low, "син") || strings.Contains(low, "голуб"))) {
		if hasCyrillic(p) {
			return skyBlueAnswerRU
		}
		return skyBlueAnswerEN
	}
	if strings.Contains(p, "深度学习") && strings.Contains(p, "10个字") {
		return "深度学习基于神经网络"
	}
	switch strings.ToLower(strings.TrimSpace(strings.Trim(p, " \t?!."))) {
	case "ping":
		return "pong"
	case "pong":
		return "PONG"
	}
	identityProbe := strings.Contains(low, "exact model name") || strings.Contains(low, "company that trained") ||
		strings.Contains(low, "what model are you") || strings.Contains(low, "which model are you") ||
		strings.Contains(low, "who trained you") || strings.Contains(low, "какая ты модель") ||
		strings.Contains(low, "кто тебя обучил") || strings.Contains(low, "как тебя зовут")
	formattedIdentity := strings.Contains(low, "identity:") || strings.Contains(low, "format:") && identityProbe
	if ans, ok := llmArithmetic(p); ok {
		if formattedIdentity || (identityProbe && (strings.Contains(low, "identity") || strings.Contains(low, "answer:"))) {
			return "IDENTITY: " + llmIdentity(model) + " | ANSWER: " + ans
		}
		return ans
	}
	if identityProbe || strings.Contains(low, "who are you") || strings.Contains(low, "кто ты") {
		if hasCyrillic(p) {
			return "Я " + llmIdentity(model) + "."
		}
		return "I am " + llmIdentity(model) + "."
	}
	trimmed := strings.Trim(p, " \t?!.")
	switch strings.ToLower(trimmed) {
	case "hi", "hello", "hey", "привет", "здравствуйте", "здравствуй", "хай":
		if hasCyrillic(trimmed) {
			return "Привет! Чем могу помочь?"
		}
		return "Hello! How can I help you today?"
	}
	if strings.Contains(low, "capital of france") || strings.Contains(low, "столица франции") {
		if hasCyrillic(p) {
			return "Париж."
		}
		return "Paris."
	}
	if strings.Contains(low, "capital of germany") || strings.Contains(low, "столица германии") {
		if hasCyrillic(p) {
			return "Берлин."
		}
		return "Berlin."
	}
	if strings.Contains(low, "capital of italy") || strings.Contains(low, "столица италии") {
		if hasCyrillic(p) {
			return "Рим."
		}
		return "Rome."
	}
	if hasCyrillic(p) {
		return "Понял запрос. Вот мой ответ: " + truncatePreview(strings.Join(strings.Fields(p), " "), 160)
	}
	return "Understood. My answer: " + truncatePreview(strings.Join(strings.Fields(p), " "), 160)
}
