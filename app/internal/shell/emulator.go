package shell

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	pathpkg "path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"ssh-honeypot/internal/canary"
)

func splitPipes(s string) []string {
	var result []string
	var current strings.Builder
	inSingle, inDouble := false, false
	parenDepth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
			current.WriteByte(c)
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
			current.WriteByte(c)
		case '\\':
			current.WriteByte(c)
			if i+1 < len(s) {
				i++
				current.WriteByte(s[i])
			}
		case '(':
			if !inSingle && !inDouble {
				parenDepth++
			}
			current.WriteByte(c)
		case ')':
			if !inSingle && !inDouble && parenDepth > 0 {
				parenDepth--
			}
			current.WriteByte(c)
		case '|':
			if !inSingle && !inDouble && parenDepth == 0 {
				if i+1 < len(s) && s[i+1] == '|' {
					i++
				}
				result = append(result, current.String())
				current.Reset()
			} else {
				current.WriteByte(c)
			}
		default:
			current.WriteByte(c)
		}
	}
	result = append(result, current.String())
	return result
}

// splitArgs splits a command line into arguments, honoring single and double quotes.
func splitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	hasToken := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			} else if c == '\\' && i+1 < len(s) && strings.ContainsRune("\"\\$`\n", rune(s[i+1])) {
				i++
				cur.WriteByte(s[i])
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			}
			hasToken = true
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

// stripShellComment removes a shell comment starting at an unquoted '#'
// that begins a word (start of line or after whitespace/operators), while
// keeping '#' inside quotes and words like ${#var} or URLs intact.
func stripShellComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			i++
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '#':
			if i == 0 || strings.ContainsRune(" \t;&|()", rune(s[i-1])) {
				return s[:i]
			}
		}
	}
	return s
}

func stripRedirects(seg string) (string, string, bool, bool) {
	var b strings.Builder
	outPath := ""
	appendOut := false
	discard := false
	inSingle, inDouble := false, false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if inSingle {
			b.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(seg) {
				i++
				b.WriteByte(seg[i])
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			b.WriteByte(c)
		case '"':
			inDouble = true
			b.WriteByte(c)
		case '\\':
			b.WriteByte(c)
			if i+1 < len(seg) {
				i++
				b.WriteByte(seg[i])
			}
		case '>':
			out := b.String()
			stderr := false
			if len(out) > 0 && out[len(out)-1] == '2' && (len(out) == 1 || out[len(out)-2] == ' ') {
				stderr = true
				b.Reset()
				b.WriteString(out[:len(out)-1])
			} else if len(out) > 0 && out[len(out)-1] == '1' && (len(out) == 1 || out[len(out)-2] == ' ') {
				b.Reset()
				b.WriteString(out[:len(out)-1])
			}
			appendFlag := false
			if i+1 < len(seg) && seg[i+1] == '>' {
				i++
				appendFlag = true
			}
			if i+1 < len(seg) && seg[i+1] == '&' {
				i++
				j := i + 1
				for j < len(seg) && (seg[j] >= '0' && seg[j] <= '9') {
					j++
				}
				fd := seg[i+1 : j]
				if !stderr && fd != "" && fd != "1" {
					discard = true
				}
				i = j - 1
				continue
			}
			i++
			for i < len(seg) && (seg[i] == ' ' || seg[i] == '\t') {
				i++
			}
			var target strings.Builder
			for i < len(seg) && seg[i] != ' ' && seg[i] != '\t' && seg[i] != ';' && seg[i] != '|' {
				if seg[i] == '\'' || seg[i] == '"' {
					q := seg[i]
					i++
					for i < len(seg) && seg[i] != q {
						target.WriteByte(seg[i])
						i++
					}
				} else if seg[i] == '\\' && i+1 < len(seg) {
					i++
					target.WriteByte(seg[i])
				} else {
					target.WriteByte(seg[i])
				}
				i++
			}
			i--
			if !stderr && target.Len() > 0 {
				outPath = target.String()
				appendOut = appendFlag
			}
		default:
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String()), outPath, appendOut, discard
}

// stripInputRedirect extracts a single `< file` input redirect outside quotes.
func stripInputRedirect(seg string) (string, string) {
	inSingle, inDouble := false, false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(seg) {
				i++
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\\':
			i++
		case '<':
			if i+1 < len(seg) && (seg[i+1] == '<' || seg[i+1] == '&' || seg[i+1] == '>') {
				continue
			}
			j := i + 1
			for j < len(seg) && (seg[j] == ' ' || seg[j] == '\t') {
				j++
			}
			var target strings.Builder
			q := byte(0)
			for j < len(seg) {
				ch := seg[j]
				if q != 0 {
					if ch == q {
						q = 0
					} else if ch == '\\' && q == '"' && j+1 < len(seg) {
						j++
						target.WriteByte(seg[j])
					} else {
						target.WriteByte(ch)
					}
					j++
					continue
				}
				if ch == '\'' || ch == '"' {
					q = ch
					j++
					continue
				}
				if ch == '\\' && j+1 < len(seg) {
					j++
					target.WriteByte(seg[j])
					j++
					continue
				}
				if ch == ' ' || ch == '\t' || ch == ';' || ch == '|' {
					break
				}
				target.WriteByte(ch)
				j++
			}
			clean := strings.TrimSpace(seg[:i] + " " + seg[j:])
			return clean, target.String()
		}
	}
	return seg, ""
}

func (s *Session) emulateWithStdin(seg, input string, depth int) string {
	args := splitArgs(seg)
	if len(args) == 0 {
		return input
	}
	cmd := baseCmd(args[0])
	if cmd == "busybox" && len(args) > 1 {
		cmd = baseCmd(args[1])
		args = args[1:]
	}
	switch cmd {
	case "cat":
		return input
	case "wc":
		return applyWc(input, args)
	case "grep", "egrep", "fgrep":
		return applyGrep(input, args)
	case "awk", "gawk", "mawk":
		return applyAwk(input, args)
	case "head":
		return applyHeadTail(input, args, true)
	case "tail":
		return applyHeadTail(input, args, false)
	case "cut":
		return applyCut(input, args)
	case "tr":
		return applyTr(input, args)
	case "sort":
		return applySort(input, args)
	case "uniq":
		return applyUniq(input, args)
	case "base64":
		return applyBase64(input, args)
	case "sed":
		return applySed(input, args)
	case "sh", "bash", "dash", "zsh":
		if depth >= 3 || isBinaryData(input) {
			return ""
		}
		return s.emulateDepth(input, depth+1)
	}
	return s.emulateSingle(seg, depth)
}

func wcFileOutput(input string, args []string, name string) string {
	lines := strings.Count(input, "\n")
	if input != "" && !strings.HasSuffix(input, "\n") {
		lines++
	}
	words := len(strings.Fields(input))
	switch {
	case hasFlag(args, "l"):
		return fmt.Sprintf("%d %s\n", lines, name)
	case hasFlag(args, "w"):
		return fmt.Sprintf("%d %s\n", words, name)
	case hasFlag(args, "c"):
		return fmt.Sprintf("%d %s\n", len(input), name)
	default:
		return fmt.Sprintf("%d %d %d %s\n", lines, words, len(input), name)
	}
}

func dateOutput(args []string) string {
	now := time.Now().UTC()
	if len(args) > 0 && strings.HasPrefix(args[0], "+") {
		weekday := int(now.Weekday())
		if weekday == 0 {
			weekday = 7
		}
		r := strings.NewReplacer(
			"%s", strconv.FormatInt(now.Unix(), 10),
			"%Y", now.Format("2006"),
			"%m", now.Format("01"),
			"%d", now.Format("02"),
			"%H", now.Format("15"),
			"%M", now.Format("04"),
			"%S", now.Format("05"),
			"%F", now.Format("2006-01-02"),
			"%T", now.Format("15:04:05"),
			"%a", now.Format("Mon"),
			"%b", now.Format("Jan"),
			"%u", strconv.Itoa(weekday),
		)
		return r.Replace(args[0][1:]) + "\n"
	}
	return now.Format("Mon Jan _2 15:04:05 UTC 2006") + "\n"
}

// EmulateCommand returns fake OS output for bot commands (stateless helper).
func EmulateCommand(line, username, hostname string, p Persona) string {
	return NewSession(username, hostname, p).Emulate(line)
}

type controlFrame struct {
	kind    string
	active  bool
	matched bool
}

func framesActive(frames []controlFrame) bool {
	for _, f := range frames {
		if !f.active {
			return false
		}
	}
	return true
}

func parentFramesActive(frames []controlFrame) bool {
	if len(frames) <= 1 {
		return true
	}
	return framesActive(frames[:len(frames)-1])
}

func firstWord(s string) (string, string) {
	i := 0
	for i < len(s) && s[i] != ' ' && s[i] != '\t' {
		i++
	}
	return s[:i], strings.TrimSpace(s[i:])
}

func (s *Session) runCondition(cond string, depth int) bool {
	if strings.TrimSpace(cond) == "" {
		s.LastExit = 1
		return false
	}
	s.emulateDepth(cond, depth+1)
	return s.LastExit == 0
}

func (s *Session) emulateDepth(line string, depth int) string {
	if depth > 4 {
		return ""
	}
	var out strings.Builder
	var frames []controlFrame
	for _, ln := range strings.Split(line, "\n") {
		ln = stripShellComment(ln)
		for _, part := range splitLogical(ln) {
			rawPart := strings.TrimSpace(part.cmd)
			if name, body, ok := parseShellFunctionDef(rawPart); ok {
				skipOp := (part.op == "&&" && s.LastExit != 0) || (part.op == "||" && s.LastExit == 0)
				if !skipOp && framesActive(frames) {
					s.Functions[name] = body
					s.LastExit = 0
				}
				continue
			}
			seg := strings.TrimSpace(s.expandVars(rawPart))
			if seg == "" {
				continue
			}
			word, rest := firstWord(seg)
			skipOp := (part.op == "&&" && s.LastExit != 0) || (part.op == "||" && s.LastExit == 0)
			if !skipOp && framesActive(frames) && word == "!" {
				if rest != "" {
					s.emulateDepth(rest, depth+1)
				}
				if s.LastExit == 0 {
					s.LastExit = 1
				} else {
					s.LastExit = 0
				}
				continue
			}
			if !skipOp && framesActive(frames) && (word == "return" || word == "exit") {
				s.LastExit = 0
				if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil {
					s.LastExit = n
				}
				return out.String()
			}
			switch word {
			case "if":
				ok := false
				if !skipOp && framesActive(frames) {
					ok = s.runCondition(rest, depth)
				}
				matched := ok || skipOp
				frames = append(frames, controlFrame{kind: "if", active: ok, matched: matched})
				continue
			case "elif":
				if len(frames) == 0 || frames[len(frames)-1].kind != "if" {
					continue
				}
				ok := false
				top := &frames[len(frames)-1]
				if !skipOp && parentFramesActive(frames) && !top.matched {
					ok = s.runCondition(rest, depth)
				}
				top.active = ok
				if ok {
					top.matched = true
				}
				continue
			case "else":
				if len(frames) == 0 || frames[len(frames)-1].kind != "if" {
					continue
				}
				top := &frames[len(frames)-1]
				parent := parentFramesActive(frames)
				top.active = parent && !top.matched
				if parent {
					top.matched = true
				}
				if rest != "" && !skipOp && top.active {
					out.WriteString(s.emulateDepth(rest, depth+1))
				}
				continue
			case "fi":
				if len(frames) > 0 && frames[len(frames)-1].kind == "if" {
					frames = frames[:len(frames)-1]
				}
				continue
			case "while", "until":
				ok := false
				if !skipOp && framesActive(frames) {
					ok = s.runCondition(rest, depth)
					if word == "until" {
						ok = !ok
					}
				}
				frames = append(frames, controlFrame{kind: "while", active: ok})
				continue
			case "for", "select":
				parent := !skipOp && framesActive(frames)
				if parent {
					f := strings.Fields(rest)
					if len(f) >= 3 && f[1] == "in" {
						s.Env[f[0]] = f[2]
					} else if len(f) >= 1 {
						s.Env[f[0]] = ""
					}
				}
				frames = append(frames, controlFrame{kind: word, active: parent})
				continue
			case "do", "then":
				if rest != "" && !skipOp && framesActive(frames) {
					out.WriteString(s.emulateDepth(rest, depth+1))
				}
				continue
			case "done":
				if len(frames) > 0 {
					switch frames[len(frames)-1].kind {
					case "while", "for", "select":
						frames = frames[:len(frames)-1]
					}
				}
				continue
			case "case":
				frames = append(frames, controlFrame{kind: "case", active: !skipOp && framesActive(frames)})
				continue
			case "esac":
				if len(frames) > 0 && frames[len(frames)-1].kind == "case" {
					frames = frames[:len(frames)-1]
				}
				continue
			case "{", "}":
				if rest != "" && !skipOp && framesActive(frames) {
					out.WriteString(s.emulateDepth(rest, depth+1))
				}
				continue
			}
			if !framesActive(frames) || skipOp {
				continue
			}
			s.LastExit = 0
			out.WriteString(s.emulatePipeline(seg, depth))
		}
	}
	return out.String()
}

func parseShellFunctionDef(seg string) (string, string, bool) {
	seg = strings.TrimSpace(seg)
	if strings.HasPrefix(seg, "function ") {
		seg = strings.TrimSpace(seg[len("function "):])
	}
	i := 0
	for i < len(seg) {
		c := seg[i]
		if c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9' {
			i++
			continue
		}
		break
	}
	if i == 0 {
		return "", "", false
	}
	name := seg[:i]
	rest := strings.TrimSpace(seg[i:])
	if !strings.HasPrefix(rest, "(") {
		return "", "", false
	}
	rest = strings.TrimSpace(rest[1:])
	if !strings.HasPrefix(rest, ")") {
		return "", "", false
	}
	rest = strings.TrimSpace(rest[1:])
	if len(rest) < 2 || rest[0] != '{' || rest[len(rest)-1] != '}' {
		return "", "", false
	}
	return name, strings.TrimSpace(rest[1 : len(rest)-1]), true
}

func findArithmeticEnd(s string, start int) (int, bool) {
	depth := 1
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth == 1 {
				if i+1 < len(s) && s[i+1] == ')' {
					return i, true
				}
				return 0, false
			}
			depth--
		}
	}
	return 0, false
}

type arithmeticParser struct {
	s string
	i int
}

func (p *arithmeticParser) skipSpaces() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *arithmeticParser) parseExpr() (int64, bool) {
	left, ok := p.parseTerm()
	if !ok {
		return 0, false
	}
	for {
		p.skipSpaces()
		if p.i >= len(p.s) || (p.s[p.i] != '+' && p.s[p.i] != '-') {
			return left, true
		}
		op := p.s[p.i]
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

func (p *arithmeticParser) parseTerm() (int64, bool) {
	left, ok := p.parseFactor()
	if !ok {
		return 0, false
	}
	for {
		p.skipSpaces()
		if p.i >= len(p.s) || (p.s[p.i] != '*' && p.s[p.i] != '/' && p.s[p.i] != '%') {
			return left, true
		}
		op := p.s[p.i]
		p.i++
		right, ok := p.parseFactor()
		if !ok {
			return 0, false
		}
		switch op {
		case '*':
			left *= right
		case '/':
			if right == 0 {
				return 0, false
			}
			left /= right
		case '%':
			if right == 0 {
				return 0, false
			}
			left %= right
		}
	}
}

func (p *arithmeticParser) parseFactor() (int64, bool) {
	p.skipSpaces()
	if p.i >= len(p.s) {
		return 0, false
	}
	switch p.s[p.i] {
	case '+':
		p.i++
		return p.parseFactor()
	case '-':
		p.i++
		v, ok := p.parseFactor()
		return -v, ok
	case '(':
		p.i++
		v, ok := p.parseExpr()
		if !ok {
			return 0, false
		}
		p.skipSpaces()
		if p.i >= len(p.s) || p.s[p.i] != ')' {
			return 0, false
		}
		p.i++
		return v, true
	default:
		start := p.i
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
		if p.i == start {
			return 0, false
		}
		v, err := strconv.ParseInt(p.s[start:p.i], 10, 64)
		return v, err == nil
	}
}

func evalShellArithmetic(expr string) (int64, bool) {
	p := &arithmeticParser{s: strings.TrimSpace(expr)}
	v, ok := p.parseExpr()
	p.skipSpaces()
	if !ok || p.i != len(p.s) {
		return 0, false
	}
	return v, true
}

func (s *Session) emulatePipeline(seg string, depth int) string {
	parts := splitPipes(seg)
	if len(parts) == 1 {
		clean, outPath, appendOut, discard := stripRedirects(seg)
		clean, inPath := stripInputRedirect(clean)
		if clean == "" {
			if outPath != "" {
				s.WriteFile(outPath, "", appendOut)
				return ""
			}
			return ""
		}
		var out string
		if inPath != "" {
			if content, ok := catFile(s.ResolvePath(inPath), s); ok {
				out = s.emulateWithStdin(clean, content, depth)
			} else if content, ok := s.ReadFile(inPath); ok {
				out = s.emulateWithStdin(clean, content, depth)
			} else {
				s.LastExit = 1
				out = fmt.Sprintf("bash: %s: No such file or directory\n", inPath)
			}
		} else {
			out = s.emulateCommandPart(clean, depth)
		}
		if outPath != "" {
			s.WriteFile(outPath, out, appendOut)
			return ""
		}
		if discard {
			return ""
		}
		return out
	}
	var out string
	var outPath string
	var appendOut, discard bool
	last := len(parts) - 1
	for i, part := range parts {
		clean, op, ao, d := stripRedirects(strings.TrimSpace(part))
		if i == last {
			outPath, appendOut, discard = op, ao, d
		}
		if i == 0 {
			if clean != "" {
				out = s.emulateCommandPart(clean, depth)
				if isStderrOnlyOutput(out) {
					out = ""
				}
			}
			continue
		}
		if clean == "" {
			continue
		}
		out = s.applyPipeline(out, clean, depth)
	}
	if outPath != "" {
		s.WriteFile(outPath, out, appendOut)
		return ""
	}
	if discard {
		return ""
	}
	return out
}

func stripSubshell(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '(' {
		return "", false
	}
	depth := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '\\':
			i++
		case '(':
			if !inSingle && !inDouble {
				depth++
			}
		case ')':
			if !inSingle && !inDouble {
				depth--
				if depth == 0 {
					if strings.TrimSpace(s[i+1:]) == "" {
						return strings.TrimSpace(s[1:i]), true
					}
					return "", false
				}
			}
		}
	}
	return "", false
}

func (s *Session) emulateCommandPart(part string, depth int) string {
	if inner, ok := stripSubshell(part); ok {
		return s.emulateDepth(inner, depth+1)
	}
	return s.emulateSingle(part, depth)
}

func isStderrOnlyOutput(out string) bool {
	trimmed := strings.TrimSpace(out)
	return strings.HasPrefix(trimmed, "bash: ") && strings.HasSuffix(trimmed, ": command not found") && !strings.Contains(trimmed, "\n")
}

func (s *Session) applyPipeline(input, part string, depth int) string {
	if inner, ok := stripSubshell(part); ok {
		return s.emulateDepth(inner, depth+1)
	}
	args := splitArgs(part)
	if len(args) == 0 {
		return input
	}
	cmd := baseCmd(args[0])
	switch cmd {
	case "grep", "egrep", "fgrep":
		return applyGrep(input, args)
	case "awk", "gawk", "mawk":
		return applyAwk(input, args)
	case "head":
		return applyHeadTail(input, args, true)
	case "tail":
		return applyHeadTail(input, args, false)
	case "more":
		return input
	case "cut":
		return applyCut(input, args)
	case "tr":
		return applyTr(input, args)
	case "sort":
		return applySort(input, args)
	case "uniq":
		return applyUniq(input, args)
	case "wc":
		return applyWc(input, args)
	case "base64":
		return applyBase64(input, args)
	case "sed":
		return applySed(input, args)
	case "sh", "bash", "dash", "zsh":
		if strings.TrimSpace(input) == "" || depth >= 3 {
			return ""
		}
		return s.emulateDepth(input, depth+1)
	}
	return s.emulateSingle(part, depth)
}

func baseCmd(cmd string) string {
	if !strings.HasPrefix(cmd, ".") {
		if i := strings.LastIndex(cmd, "/"); i >= 0 {
			return cmd[i+1:]
		}
	}
	return cmd
}

func (s *Session) emulateSingle(seg string, depth int) string {
	args := splitArgs(seg)
	if len(args) == 0 {
		return ""
	}
	for len(args) > 0 && strings.Contains(args[0], "=") && !strings.HasPrefix(args[0], "=") {
		if kv := strings.SplitN(args[0], "=", 2); kv[0] != "" {
			s.Env[kv[0]] = kv[1]
		}
		seg = strings.TrimSpace(strings.TrimPrefix(seg, args[0]))
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	username := s.Username
	hostname := s.Hostname
	p := s.Persona
	rawCmd := args[0]
	restArgs := args[1:]
	rest := strings.TrimSpace(strings.TrimPrefix(seg, rawCmd))
	cmd := baseCmd(rawCmd)
	if cmd == "busybox" && len(restArgs) > 0 {
		rawCmd = restArgs[0]
		cmd = baseCmd(rawCmd)
		restArgs = restArgs[1:]
		rest = strings.Join(restArgs, " ")
	} else if cmd == "sendmail" {
		return ""
	}
	if body, ok := s.Functions[rawCmd]; ok {
		saved := s.Positional
		s.Positional = append([]string(nil), restArgs...)
		out := s.emulateDepth(body, depth+1)
		s.Positional = saved
		return out
	}

	switch cmd {
	case "for", "do", "done", "if", "then", "fi", "else", "elif", "while", "until",
		"select", "case", "esac", "function", "return", "continue", "break", "read", ":",
		"xargs", "su":
		return ""
	}

	var out strings.Builder

	switch cmd {
	case "cd":
		target := s.Home
		targs := nonFlagArgs(restArgs)
		if len(targs) > 0 {
			target = targs[0]
		}
		abs := s.ResolvePath(target)
		s.Cwd = abs
		s.Env["PWD"] = abs
		return ""
	case "export":
		names := nonFlagArgs(restArgs)
		if len(names) == 0 {
			for _, k := range sortedEnvKeys(s.Env) {
				out.WriteString("export " + k + "=" + s.Env[k] + "\n")
			}
			break
		}
		for _, kv := range names {
			if strings.Contains(kv, "=") {
				parts := strings.SplitN(kv, "=", 2)
				if parts[0] != "" {
					s.Env[parts[0]] = parts[1]
				}
			}
		}
		return ""
	case "unset":
		for _, k := range nonFlagArgs(restArgs) {
			delete(s.Env, k)
		}
		return ""
	case "true":
		s.LastExit = 0
		return ""
	case "false":
		s.LastExit = 1
		return ""
	case "set":
		if len(restArgs) > 0 && restArgs[0] == "--" {
			s.Positional = append([]string(nil), restArgs[1:]...)
		}
		return ""
	case "shift":
		n := 1
		if len(restArgs) > 0 {
			if v, err := strconv.Atoi(restArgs[0]); err == nil && v >= 0 {
				n = v
			}
		}
		if n >= len(s.Positional) {
			s.Positional = nil
		} else {
			s.Positional = append([]string(nil), s.Positional[n:]...)
		}
		s.LastExit = 0
		return ""
	case "eval":
		inner := strings.TrimSpace(rest)
		if inner == "" {
			return ""
		}
		return s.emulateDepth(inner, depth+1)
	case "stat":
		format := "%Y"
		target := ""
		for i := 0; i < len(restArgs); i++ {
			a := restArgs[i]
			switch {
			case a == "-c" || a == "--format":
				if i+1 < len(restArgs) {
					i++
					format = restArgs[i]
				}
			case strings.HasPrefix(a, "--format="):
				format = strings.TrimPrefix(a, "--format=")
			case strings.HasPrefix(a, "-c") && len(a) > 2:
				format = a[2:]
			case strings.HasPrefix(a, "-"):
				continue
			default:
				target = a
			}
		}
		if target == "" {
			return ""
		}
		abs := s.ResolvePath(target)
		content, ok := s.Files[abs]
		if !ok {
			content, ok = catFile(abs, s)
		}
		if !ok && s.Dirs[abs] {
			ok = true
		}
		if !ok {
			s.LastExit = 1
			out.WriteString(fmt.Sprintf("stat: cannot stat '%s': No such file or directory\n", target))
			return out.String()
		}
		switch {
		case strings.Contains(format, "%s"):
			out.WriteString(itoa(len(content)) + "\n")
		case strings.Contains(format, "%n"):
			out.WriteString(abs + "\n")
		case strings.Contains(format, "%F"):
			out.WriteString("regular file\n")
		default:
			out.WriteString(itoa(1736935200) + "\n")
		}
		return out.String()
	case "test", "[":
		targs := restArgs
		if cmd == "[" && len(targs) > 0 && targs[len(targs)-1] == "]" {
			targs = targs[:len(targs)-1]
		}
		if shellTest(targs, s) {
			s.LastExit = 0
		} else {
			s.LastExit = 1
		}
		return ""
	case "exit", "chown", "sleep", "ln", "rmdir",
		"ulimit", "sync", "clear", "kill", "wait",
		"lsattr", "lockr", "insmod", "rmmod", "modprobe", "sysctl",
		"swapon", "swapoff", "ufw", "firewall-cmd", "nft", "timedatectl",
		"hostnamectl", "locale", "stty", "tput", "reset", "reboot", "shutdown",
		"poweroff", "telinit", "ftp", "scp", "sftp",
		"socat", "tcpdump", "tar", "gzip", "xz":
		return ""
	case "chmod":
		args := nonFlagArgs(restArgs)
		if len(args) < 2 {
			return ""
		}
		for _, f := range args[1:] {
			abs := s.ResolvePath(f)
			if _, ok := s.Files[abs]; ok {
				continue
			}
			if s.Dirs[abs] {
				continue
			}
			s.LastExit = 1
			out.WriteString(fmt.Sprintf("chmod: cannot access '%s': No such file or directory\n", f))
		}
		return out.String()
	case "tftp":
		target := flagValue(restArgs, "-l", "--local-file")
		if target != "" {
			s.WriteFile(target, fakeBinaryContent, false)
		}
		return ""
	case "nc", "ncat":
		if hasFlag(restArgs, "l") || strings.Contains(" "+seg+" ", " -l ") {
			return ""
		}
		if len(nonFlagArgs(restArgs)) >= 2 {
			return fakeBinaryContent
		}
		return ""
	case "gunzip":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if data, ok := s.ReadFile(files[0]); ok {
				if strings.HasSuffix(strings.ToLower(files[0]), ".gz") {
					return fakeBinaryContent
				}
				return data
			}
		}
		return ""
	case "history":
		if hasFlag(restArgs, "c") {
			s.HistoryCleared = true
		}
		return ""
	case "enable":
		if len(nonFlagArgs(restArgs)) == 0 {
			out.WriteString("enable .\nenable :\nenable [\nenable alias\nenable bg\nenable cd\nenable echo\nenable enable\nenable eval\nenable exec\nenable exit\nenable export\nenable kill\nenable printf\nenable pwd\nenable read\nenable test\nenable true\nenable type\nenable unset\nenable wait\n")
		}
		return out.String()
	case "killall":
		for _, name := range nonFlagArgs(restArgs) {
			if _, ok := s.Processes[name]; ok {
				delete(s.Processes, name)
				continue
			}
			if isKnownServiceProcess(name) || isRivalMinerProcess(name) {
				continue
			}
			out.WriteString(name + ": no process found\n")
		}
		return out.String()
	case "pkill":
		for _, pattern := range nonFlagArgs(restArgs) {
			for name := range s.Processes {
				if name == pattern || strings.Contains(name, pattern) {
					delete(s.Processes, name)
				}
			}
		}
		return ""
	case "chattr":
		for _, f := range restArgs {
			if strings.HasPrefix(f, "-") || strings.HasPrefix(f, "+") {
				continue
			}
			abs := s.ResolvePath(f)
			if s.Dirs[abs] {
				continue
			}
			if _, ok := s.Files[abs]; ok {
				continue
			}
			if _, ok := catFile(abs, s); !ok {
				out.WriteString(fmt.Sprintf("chattr: No such file or directory while trying to stat %s\n", abs))
			}
		}
		return out.String()
	case "rm":
		for _, a := range nonFlagArgs(restArgs) {
			abs := s.ResolvePath(a)
			base := pathpkg.Base(abs)
			if base == ".bash_history" || base == ".zsh_history" {
				s.HistoryCleared = true
			}
			s.removePath(abs)
		}
		return ""
	case "mkdir":
		for _, a := range nonFlagArgs(restArgs) {
			s.Dirs[s.ResolvePath(a)] = true
		}
		return ""
	case "touch":
		for i := 0; i < len(restArgs); i++ {
			a := restArgs[i]
			if a == "-d" || a == "-t" || a == "-r" {
				if i+1 < len(restArgs) {
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			abs := s.ResolvePath(a)
			if _, exists := s.Files[abs]; !exists {
				s.Files[abs] = ""
			}
		}
		return ""
	case "cp", "mv":
		files := nonFlagArgs(restArgs)
		if len(files) < 2 {
			s.LastExit = 1
			return ""
		}
		src := files[len(files)-2]
		dst := files[len(files)-1]
		srcAbs := s.ResolvePath(src)
		srcData, ok := s.Files[srcAbs]
		if !ok {
			srcData, ok = catFile(srcAbs, s)
		}
		if !ok {
			s.LastExit = 1
			return ""
		}
		if len(srcData) > maxVirtualFile {
			srcData = srcData[:maxVirtualFile]
		}
		dstAbs := s.ResolvePath(dst)
		if s.Dirs[dstAbs] || strings.HasSuffix(dst, "/") {
			dstAbs = pathpkg.Join(dstAbs, pathpkg.Base(srcAbs))
		}
		s.Files[dstAbs] = srcData
		if cmd == "mv" {
			delete(s.Files, srcAbs)
		}
		return ""
	case "ls":
		out.WriteString(lsOutput(restArgs, s))
	case "whoami":
		out.WriteString(username + "\n")
	case "id":
		if isRoot(username) {
			out.WriteString("uid=0(root) gid=0(root) groups=0(root)\n")
		} else {
			out.WriteString(fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo),44(video),999(render)\n", username, username, username))
		}
	case "groups":
		if isRoot(username) {
			out.WriteString("root\n")
		} else {
			out.WriteString(username + " sudo video render\n")
		}
	case "pwd":
		out.WriteString(s.Cwd + "\n")
	case "arch":
		out.WriteString(p.Arch + "\n")
	case "nproc":
		out.WriteString(fmt.Sprintf("%d\n", p.CPUs))
	case "getconf":
		switch {
		case strings.Contains(rest, "LONG_BIT"):
			out.WriteString("64\n")
		case strings.Contains(rest, "NPROCESSORS"):
			out.WriteString(fmt.Sprintf("%d\n", p.CPUs))
		case strings.Contains(rest, "PAGESIZE"):
			out.WriteString("4096\n")
		}
	case "hostname":
		switch {
		case hasFlag(restArgs, "I") || hasFlag(restArgs, "i"):
			out.WriteString(personaIP(p) + "\n")
		case hasFlag(restArgs, "f") || hasFlag(restArgs, "d"):
			out.WriteString(hostname + "\n")
		default:
			out.WriteString(hostname + "\n")
		}
	case "hostid":
		out.WriteString("007f0101\n")
	case "echo":
		out.WriteString(echoFor(seg, restArgs, hostname, p))
	case "printf":
		out.WriteString(printfOutput(restArgs))
	case "cat":
		out.WriteString(catOutput(restArgs, s))
	case "more":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			out.WriteString(catOutput(files, s))
		}
	case "hexdump":
		out.WriteString(hexdumpOutput(restArgs, s))
	case "readlink":
		out.WriteString(readlinkOutput(restArgs, s))
	case "pidof":
		out.WriteString(s.pidofOutput(restArgs))
	case "head", "tail":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if content, ok := catFile(s.ResolvePath(files[len(files)-1]), s); ok {
				if cmd == "head" {
					out.WriteString(applyHeadTail(content, restArgs, true))
				} else {
					out.WriteString(applyHeadTail(content, restArgs, false))
				}
			} else {
				s.LastExit = 1
				out.WriteString(fmt.Sprintf("%s: cannot open %s for reading: No such file or directory\n", cmd, files[len(files)-1]))
			}
		}
	case "grep", "egrep", "fgrep":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			file := s.ResolvePath(files[len(files)-1])
			if content, ok := catFile(file, s); ok {
				res := applyGrep(content, args)
				if res == "" {
					s.LastExit = 1
				}
				out.WriteString(res)
				break
			}
		}
		switch {
		case strings.Contains(seg, "/proc/cpuinfo"):
			if hasFlag(restArgs, "c") && strings.Contains(seg, "processor") {
				out.WriteString(fmt.Sprintf("%d\n", p.CPUs))
			} else {
				out.WriteString("model name\t: " + p.CPUModel + "\n")
			}
		case strings.Contains(seg, "/etc/os-release"):
			if strings.Contains(seg, "PRETTY") {
				out.WriteString(fmt.Sprintf("PRETTY_NAME=%q\n", prettyName(p)))
			} else if strings.Contains(seg, "VERSION") {
				out.WriteString(fmt.Sprintf("VERSION_ID=%q\n", p.DistroRelease))
			} else if strings.Contains(seg, "ID=") {
				out.WriteString("ID=" + distroID(p) + "\n")
			} else {
				s.LastExit = 1
			}
		default:
			s.LastExit = 1
		}
	case "awk", "gawk", "mawk":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if content, ok := catFile(s.ResolvePath(files[len(files)-1]), s); ok {
				out.WriteString(applyAwk(content, args))
			}
		}
	case "uname":
		out.WriteString(unameOutput(rest, hostname, p))
	case "uptime":
		if hasFlag(restArgs, "p") {
			out.WriteString(prettyUptime(p.UptimeSeconds) + "\n")
		} else {
			out.WriteString(uptimeLine(p))
		}
	case "date":
		out.WriteString(dateOutput(restArgs))
	case "wc":
		files := nonFlagArgs(restArgs)
		for _, f := range files {
			content, ok := catFile(s.ResolvePath(f), s)
			if !ok {
				s.LastExit = 1
				out.WriteString("wc: " + f + ": No such file or directory\n")
				continue
			}
			out.WriteString(wcFileOutput(content, restArgs, f))
		}
	case "lscpu":
		out.WriteString(lscpuOutput(p))
	case "lspci":
		out.WriteString(lspciOutput(rest, p))
	case "nvidia-smi":
		out.WriteString(nvidiaOutput(rest, p))
	case "curl":
		out.WriteString(curlOutput(seg, restArgs, s))
	case "wget":
		out.WriteString(wgetOutput(seg, restArgs, s))
	case "good":
		out.WriteString(wgetOutput(seg, restArgs, s))
	case "strings":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if content, ok := catFile(s.ResolvePath(files[len(files)-1]), s); ok {
				for _, ln := range strings.Split(content, "\n") {
					if len(strings.TrimSpace(ln)) >= 4 {
						out.WriteString(ln + "\n")
					}
				}
			} else if data, ok := s.ReadFile(files[len(files)-1]); ok {
				out.WriteString(data)
			}
		}
	case "ldd":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if _, ok := s.ReadFile(files[0]); ok {
				out.WriteString("\tlinux-vdso.so.1 (0x00007ffe0e5f3000)\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f2c1a3d6000)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f2c1a5f9000)\n")
			} else {
				out.WriteString("\tnot a dynamic executable\n")
			}
		}
	case "openssl":
		if strings.Contains(rest, "version") {
			out.WriteString("OpenSSL 3.0.11 19 Sep 2023 (Library: OpenSSL 3.0.11 19 Sep 2023)\n")
		}
	case "ip":
		out.WriteString(ipOutput(rest, p))
	case "ifconfig":
		out.WriteString(fmt.Sprintf("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet %s  netmask 255.255.255.0  broadcast 10.0.0.255\n        ether 02:42:0a:00:00:05  txqueuelen 1000  (Ethernet)\n", personaIP(p)))
	case "route":
		out.WriteString("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n0.0.0.0         10.0.0.1        0.0.0.0         UG    0      0        0 eth0\n10.0.0.0        0.0.0.0         255.255.255.0   U     0      0        0 eth0\n")
	case "ssh":
		if hasFlag(restArgs, "V") {
			out.WriteString("OpenSSH_8.2p1 Debian-4\n")
		} else {
			out.WriteString("bash: ssh: command not found\n")
			s.LastExit = 1
		}
	case "env":
		if len(nonFlagArgs(restArgs)) > 0 {
			inner := strings.Join(restArgs, " ")
			return s.emulateDepth(inner, depth+1)
		}
		out.WriteString(envOutput(s))
	case "printenv":
		names := nonFlagArgs(restArgs)
		if len(names) == 0 {
			out.WriteString(envOutput(s))
		} else {
			for _, n := range names {
				if v, ok := s.Env[n]; ok {
					out.WriteString(v + "\n")
				} else {
					s.LastExit = 1
				}
			}
		}
	case "which", "type":
		for _, a := range nonFlagArgs(restArgs) {
			if _, ok := s.Files[s.ResolvePath(a)]; ok {
				out.WriteString(s.ResolvePath(a) + "\n")
				continue
			}
			if path := toolPath(a); path != "" {
				out.WriteString(path + "\n")
			} else if cmd == "type" {
				out.WriteString("bash: type: " + a + ": not found\n")
				s.LastExit = 1
			}
		}
	case "command":
		if hasFlag(restArgs, "v") {
			for _, a := range nonFlagArgs(restArgs) {
				if path := toolPath(a); path != "" {
					out.WriteString(path + "\n")
				} else {
					s.LastExit = 1
				}
			}
		}
	case "ping":
		if hasFlag(restArgs, "c") || strings.Contains(seg, "-c") {
			out.WriteString("1 packets transmitted, 1 received, 0% packet loss\n")
		}
	case "ps":
		if strings.Contains(rest, "aux") {
			out.WriteString(fmt.Sprintf("USER       PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1 169432 11920 ?        Ss   Jan14   0:03 /sbin/init\nroot       432  0.0  0.1  15432  6420 ?        Ss   Jan14   0:00 /usr/sbin/sshd -D\nroot      1287  0.0  0.2  18764  9512 ?        S    12:00   0:00 sshd: %s [priv]\nroot      1350  0.0  0.3  21000 12500 ?        S    12:00   0:00 sshd: %s@pts/0\n%s     1402  0.0  0.1   9200  4100 pts/0    Ss   12:00   0:00 -bash\n", username, username, username))
		} else {
			out.WriteString("  PID TTY      TIME CMD\n  1 ?     00:00:01 systemd\n  2 ?     00:00:01 kthreadd\n  432 ?    00:00:00 sshd\n 1402 pts/0 00:00:00 bash\n")
		}
	case "mount":
		if p.Container != "" {
			out.WriteString("overlay on / type overlay (rw,relatime,lowerdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12911/fs,upperdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12912/diff)\nproc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n")
		} else {
			out.WriteString("sysfs on /sys type sysfs (rw,nosuid,nodev,noexec)\nproc on /proc type proc (rw,nosuid,nodev,noexec)\n/dev/sda1 on / type ext4 (rw,relatime)\n")
		}
	case "netstat":
		if strings.Contains(seg, "-tulpn") || strings.Contains(seg, "-tln") || strings.Contains(seg, "-tuln") {
			out.WriteString("tcp  0  0 0.0.0.0:22  0.0.0.0:*  LISTEN  432/sshd\n")
		}
	case "ss":
		if hasFlag(restArgs, "t") || strings.Contains(rest, "tuln") {
			out.WriteString("State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\ntcp   LISTEN 0  128  0.0.0.0:22  0.0.0.0:*\n")
		}
	case "systemctl":
		switch {
		case strings.Contains(seg, "is-active"):
			out.WriteString("active\n")
		case strings.Contains(seg, "status"):
			out.WriteString("● sshd.service - OpenSSH server daemon\n   Loaded: loaded (/lib/systemd/system/ssh.service; enabled; preset: enabled)\n   Active: active (running) since Mon 2026-01-12 10:00:00 UTC\n Main PID: 432 (sshd)\n")
		case strings.Contains(seg, "list-units") || strings.Contains(seg, "running"):
			out.WriteString("sshd.service  loaded active running OpenSSH daemon\ncron.service  loaded active running Regular background program processing daemon\n")
		}
	case "service":
		if strings.Contains(seg, "sshd") {
			out.WriteString("sshd is running\n")
		}
	case "time":
		out.WriteString("0.00user 0.00system 0:00.00elapsed 0%CPU\n")
	case "dmidecode":
		if strings.Contains(seg, "processor-version") || hasFlag(restArgs, "s") || strings.Contains(seg, "system-product-name") {
			if strings.Contains(seg, "product-name") {
				out.WriteString("PowerEdge R740\n")
			} else {
				out.WriteString(p.CPUModel + "\n")
			}
		} else {
			out.WriteString("Handle 0x0001, DMI type 1, 27 bytes\nSystem Information\n\tManufacturer: Dell Inc.\n\tProduct Name: PowerEdge R740\n\tSerial Number: 8H2KJ4T2\n\nHandle 0x0002, DMI type 4, 48 bytes\nProcessor Information\n\tManufacturer: Intel\n\tVersion: " + p.CPUModel + "\n\tCore Count: " + strconv.Itoa(p.CPUs) + "\n")
		}
	case "free":
		out.WriteString(freeOutput(p))
	case "df":
		out.WriteString(dfOutput(p))
	case "dd":
		out.WriteString(ddOutput(restArgs, s))
	case "file":
		out.WriteString(fileOutput(restArgs, s))
	case "w", "who":
		out.WriteString(fmt.Sprintf("%s pts/0 1.2.3.4 12:34  still logged in\nroot  tty1  Jan 14 10:00\n", username))
	case "last", "lastlog":
		out.WriteString(fmt.Sprintf("root pts/0 1.2.3.4 Mon Jan 15 12:34 still logged in\n%s pts/1 1.2.3.4 Mon Jan 15 11:02 still logged in\n", username))
	case "crontab":
		if hasFlag(restArgs, "l") {
			out.WriteString(fmt.Sprintf("no crontab for %s\n", username))
		}
	case "systemd-detect-virt":
		out.WriteString(p.Virt + "\n")
	case "kubectl":
		if strings.Contains(rest, "version") || strings.Contains(rest, "client") {
			out.WriteString("Client Version: v1.29.4\nKustomize Version: v5.0.4-0.20230601165947-6ce0bf390ce3\n")
		} else if strings.Contains(rest, "get") {
			out.WriteString("NAME                 READY   STATUS    RESTARTS   AGE\nweb-7d9f8b6c5d-abcde 1/1     Running   0          4d\n")
		} else if p.ServiceAccount {
			out.WriteString("NAME                 READY   STATUS    RESTARTS   AGE\nweb-7d9f8b6c5d-abcde 1/1     Running   0          4d\n")
		} else {
			out.WriteString("The connection to the server localhost:8080 was refused - did you specify the right host or port?\n")
		}
	case "docker":
		out.WriteString("bash: docker: command not found\n")
	case "lsblk":
		out.WriteString("NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\nsda      8:0    0   40G  0 disk\n└─sda1   8:1    0   40G  0 part /\n")
	case "iptables":
		if strings.Contains(seg, "-L") || strings.Contains(seg, "list") {
			out.WriteString("Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain FORWARD (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n")
		}
	case "lsb_release":
		out.WriteString(fmt.Sprintf("Distributor ID:\t%s\nDescription:\t%s\nRelease:\t%s\nCodename:\t%s\n", distroID(p), prettyName(p), p.DistroRelease, "bookworm"))
	case "getent":
		if strings.Contains(seg, "passwd") {
			out.WriteString(passwdContent(username))
		} else if strings.Contains(seg, "hosts") {
			out.WriteString(fmt.Sprintf("127.0.0.1 localhost\n127.0.1.1 %s\n", hostname))
		}
	case "python", "python3":
		if hasFlag(restArgs, "version") || hasFlag(restArgs, "V") {
			out.WriteString("Python 3.11.2\n")
		}
	case "perl":
		if strings.Contains(rest, "-v") {
			out.WriteString("This is perl 5, version 36, subversion 0 (v5.36.0) built for x86_64-linux-gnu\n")
		}
	case "base64":
		if hasFlag(restArgs, "d") || strings.Contains(rest, "--decode") {
			out.WriteString(applyBase64(strings.Join(nonFlagArgs(restArgs), "\n"), args))
		}
	case "sudo", "nohup", "setsid", "timeout", "nice", "stdbuf":
		remaining := stripPrefixArgs(cmd, restArgs)
		if len(remaining) > 0 {
			inner := joinArgs(remaining)
			return s.emulateDepth(inner, depth+1)
		}
		return ""
	case "sh", "bash", "dash", "zsh":
		for i, a := range restArgs {
			if a == "-c" && i+1 < len(restArgs) {
				return s.emulateDepth(restArgs[i+1], depth+1)
			}
		}
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if content, ok := s.ReadFile(files[0]); ok {
				if isBinaryData(content) {
					return ""
				}
				return s.emulateDepth(content, depth+1)
			}
		}
		return ""
	case "source", ".":
		files := nonFlagArgs(restArgs)
		if len(files) > 0 {
			if content, ok := s.ReadFile(files[0]); ok {
				if isBinaryData(content) {
					return ""
				}
				return s.emulateDepth(content, depth+1)
			}
		}
		return ""
	case "busybox":
		out.WriteString(busyboxList)
	case "passwd", "chpasswd", "useradd", "usermod", "chsh":
		if cmd == "passwd" {
			out.WriteString("passwd: password updated successfully\n")
		}
	default:
		if strings.HasPrefix(rawCmd, "./") || strings.HasPrefix(rawCmd, "/") || strings.HasSuffix(rawCmd, ".sh") || strings.HasSuffix(rawCmd, ".bin") {
			if content, ok := s.ReadFile(rawCmd); ok {
				abs := s.ResolvePath(rawCmd)
				if isBinaryData(content) || isBotPayloadPath(abs) {
					s.simulatePayloadRun(abs)
					return ""
				}
				return s.emulateDepth(content, depth+1)
			}
			s.LastExit = 1
			return fmt.Sprintf("bash: %s: No such file or directory\n", rawCmd)
		}
		switch {
		case strings.Contains(seg, "update") && (cmd == "apt" || cmd == "apt-get" || cmd == "yum" || cmd == "dnf"):
			out.WriteString("Get:1 file:/etc/apt/mirrors/debian.list Mirrorlist [40 B]\nGet:5 file:/etc/apt/mirrors/debian-security.list Mirrorlist [25 B]\nReading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nAll packages are up to date.\n")
		case cmd == "perl" || cmd == "python" || cmd == "python3" || cmd == "php" || cmd == "ruby":
			return ""
		case rawCmd != "":
			s.LastExit = 1
			out.WriteString(fmt.Sprintf("bash: %s: command not found\n", rawCmd))
		}
	}
	return out.String()
}

func joinArgs(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`|&;<>()*?[]{}!") {
			parts[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

func stripPrefixArgs(cmd string, args []string) []string {
	idx := 0
	valueFlags := map[string]bool{}
	switch cmd {
	case "sudo":
		valueFlags = map[string]bool{"-u": true, "-g": true, "-C": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true, "-T": true}
	case "timeout":
		valueFlags = map[string]bool{"-s": true, "--signal": true, "-k": true, "--kill-after": true}
	case "stdbuf":
		valueFlags = map[string]bool{"-i": true, "-o": true, "-e": true}
	case "nice":
		valueFlags = map[string]bool{"-n": true, "--adjustment": true}
	}
	for idx < len(args) {
		a := args[idx]
		if a == "--" {
			idx++
			break
		}
		if strings.HasPrefix(a, "-") {
			if valueFlags[a] && idx+1 < len(args) {
				idx += 2
				continue
			}
			if cmd == "nice" && len(a) > 1 && a[1] >= '0' && a[1] <= '9' {
				idx++
				continue
			}
			idx++
			continue
		}
		// timeout takes a duration positional argument before the command.
		if cmd == "timeout" {
			idx++
			continue
		}
		if cmd == "nice" && idx == 0 {
			if _, err := strconv.Atoi(a); err == nil {
				idx++
				continue
			}
		}
		break
	}
	if idx >= len(args) {
		return nil
	}
	return args[idx:]
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			if strings.Contains(a[1:], flag) {
				return true
			}
		} else if a == "--"+flag {
			return true
		}
	}
	return false
}

func nonFlagArgs(args []string) []string {
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func isRoot(username string) bool { return username == "root" }

func homeDir(username string) string {
	if isRoot(username) {
		return "/root"
	}
	return "/home/" + username
}

const busyboxList = "BusyBox v1.36.1 (2024-01-15 12:00:00 UTC) multi-call binary.\n\nUsage: busybox [function [arguments]...]\n\nCurrently defined functions:\n\t[, [[, ash, awk, base64, bash, cat, chgrp, chmod, chown, cp, cut, date,\n\tdd, df, echo, egrep, env, find, free, grep, gunzip, gzip, head, hostname,\n\tid, ifconfig, ip, kill, ln, ls, mkdir, mount, mv, netstat, nproc, pidof,\n\tping, ps, pwd, rm, rmdir, sed, sh, sleep, sort, stat, strings, sync, tail,\n\ttar, tee, telnet, test, tftp, top, touch, tr, traceroute, true, udhcpc,\n\tumount, uname, uniq, uptime, vi, wc, wget, which, xargs\n"

func uptimeLine(p Persona) string {
	secs := int64(p.UptimeSeconds)
	days := secs / 86400
	if days < 1 {
		hours := secs / 3600
		rem := secs % 3600
		return fmt.Sprintf(" %s up %d:%02d,  1 user,  load average: 0.12, 0.08, 0.06\n", time.Now().UTC().Format("15:04:05"), hours, rem/60)
	}
	rem := secs % 86400
	return fmt.Sprintf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.12, 0.08, 0.06\n", time.Now().UTC().Format("15:04:05"), days, rem/3600, (rem%3600)/60)
}

func prettyUptime(seconds float64) string {
	secs := int64(seconds)
	units := []struct {
		name string
		sec  int64
	}{
		{"year", 31536000},
		{"month", 2592000},
		{"week", 604800},
		{"day", 86400},
		{"hour", 3600},
		{"minute", 60},
	}
	var parts []string
	for _, u := range units {
		if n := secs / u.sec; n > 0 {
			name := u.name
			if n != 1 {
				name += "s"
			}
			parts = append(parts, fmt.Sprintf("%d %s", n, name))
			secs %= u.sec
		}
	}
	if len(parts) == 0 {
		return "up 0 minutes"
	}
	return "up " + strings.Join(parts, ", ")
}

// simulateUtilityProbe answers the bot's shell-utility availability probe.
// The probe defines _filter_find_utility/_filter_try and loops over a list of
// base utilities, printing utilities-ok or utility-failed and exiting. The
// generic parser is deliberately lightweight and cannot model function return
// propagation through nested if/then blocks, so emulate the probe directly.
func (s *Session) simulateUtilityProbe(line string) (string, bool) {
	if !strings.Contains(line, "_filter_find_utility") || !strings.Contains(line, "for _filter_utility in") {
		return "", false
	}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		first := fields[0]
		if first == "ash" || first == "ksh" || strings.HasSuffix(first, "/ash") || strings.HasSuffix(first, "/ksh") {
			return "", false
		}
	}
	marker := regexp.MustCompile(`check_[0-9a-fA-F]+_begin`).FindString(line)
	if marker == "" {
		return "", false
	}
	endMarker := strings.Replace(marker, "_begin", "_end", 1)
	status := 0
	if idx := strings.Index(line, "for _filter_utility in"); idx >= 0 {
		rest := line[idx+len("for _filter_utility in"):]
		if semi := strings.Index(rest, ";"); semi >= 0 {
			rest = rest[:semi]
		}
		for _, utility := range strings.Fields(rest) {
			utility = strings.Trim(utility, `"'`)
			if utility == "" {
				continue
			}
			if utility != "true" && utility != "false" && utility != "cat" && utility != "head" && utility != "tail" &&
				utility != "sort" && utility != "wc" && utility != "date" && utility != "uname" && toolPath(utility) == "" {
				status = 1
				break
			}
		}
	}
	if status != 0 {
		return fmt.Sprintf("\n%s\nutility-failed\n\n%s:%d\n", marker, endMarker, status), true
	}
	return fmt.Sprintf("\n%s\nutilities-ok\n\n%s:0\n", marker, endMarker), true
}

// simulateShellBehaviorProbe answers a common multi-line bot probe that checks
// command/path errors and script execution. Running it through the lightweight
// parser would leak parser noise instead of the structured FILTER block.
func (s *Session) simulateShellBehaviorProbe(line string) (string, bool) {
	if !strings.Contains(line, "===SHELL_BEHAVIOR===") || !strings.Contains(line, "FILTER:") {
		return "", false
	}
	p := s.Persona
	gpu := ""
	if p.GPUVendor != "" {
		gpu = gpuLspciLine(p)
	}
	filter := "===SHELL_BEHAVIOR===\n" +
		"path_err=bash: line 1: ./xxxxxx: No such file or directory\n" +
		"cmd_err=bash: line 1: xxxxxx: command not found\n" +
		"execute_err=xxxxxx\n" +
		"===DONE==="
	var b strings.Builder
	b.WriteString("UNAME:")
	b.WriteString(unameFull(s.Hostname, p))
	b.WriteString("\nARCH:")
	b.WriteString(p.Arch)
	b.WriteString("\n")
	fmt.Fprintf(&b, "UPTIME:%.0f\n", p.UptimeSeconds)
	fmt.Fprintf(&b, "CPUS:%d\n", p.CPUs)
	b.WriteString("CPU_MODEL: ")
	b.WriteString(p.CPUModel)
	b.WriteString("\nGPU: ")
	b.WriteString(gpu)
	b.WriteString("\nLAST: root pts/0 1.2.3.4 Mon Jan 15 12:34 still logged in\nFILTER:")
	b.WriteString(filter)
	b.WriteByte('\n')
	return b.String(), true
}

func echoFor(seg string, args []string, hostname string, p Persona) string {
	switch {
	case strings.Contains(seg, "UNAME:"):
		return "UNAME:" + unameFull(hostname, p) + "\n"
	case strings.Contains(seg, "ARCH:"):
		return "ARCH:" + p.Arch + "\n"
	case strings.Contains(seg, "UPTIME:"):
		return fmt.Sprintf("UPTIME:%.0f\n", p.UptimeSeconds)
	case strings.Contains(seg, "CPUS:"):
		return fmt.Sprintf("CPUS:%d\n", p.CPUs)
	case strings.Contains(seg, "CPU_MODEL:"):
		return "CPU_MODEL: " + p.CPUModel + "\n"
	case strings.Contains(seg, "GPU:"):
		if p.GPUVendor != "" {
			return "GPU: " + gpuLspciLine(p) + "\n"
		}
		return "GPU: \n"
	case strings.Contains(seg, "CAT_HELP:"):
		return "CAT_HELP: Usage: cat [OPTION]... [FILE]... -n number output lines\n"
	case strings.Contains(seg, "LS_HELP:"):
		return "LS_HELP: Usage: ls [OPTION]... [FILE]... -l use a long listing format\n"
	case strings.Contains(seg, "LAST:"):
		return "LAST: root pts/0 1.2.3.4 Mon Jan 15 12:34 still logged in\n"
	}
	flags := ""
	idx := 0
	for idx < len(args) {
		a := args[idx]
		if strings.HasPrefix(a, "-") && len(a) > 1 && strings.Trim(a[1:], "neE") == "" {
			flags += a[1:]
			idx++
			continue
		}
		break
	}
	arg := strings.Join(args[idx:], " ")
	if strings.Contains(flags, "e") || strings.Contains(arg, `\x`) || strings.Contains(arg, `\0`) || strings.Contains(arg, `\n`) {
		arg = decodeEscapes(arg)
	}
	if strings.Contains(flags, "n") {
		return arg
	}
	return arg + "\n"
}

func printfOutput(args []string) string {
	if len(args) == 0 {
		return ""
	}
	format := decodeEscapes(args[0])
	extra := args[1:]
	re := regexp.MustCompile(`%[sd]`)
	out := re.ReplaceAllStringFunc(format, func(m string) string {
		if len(extra) == 0 {
			return ""
		}
		v := extra[0]
		extra = extra[1:]
		if m == "%d" {
			if _, err := strconv.Atoi(v); err != nil {
				return "0"
			}
		}
		return v
	})
	return out
}

func decodeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case '\'':
			b.WriteByte('\'')
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			b.WriteString(`\x`)
		case '0':
			j := i + 1
			for j < len(s) && j < i+4 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			if j > i+1 {
				if v, err := strconv.ParseUint(s[i+1:j], 8, 8); err == nil {
					b.WriteByte(byte(v))
					i = j - 1
					continue
				}
			}
			b.WriteByte(0)
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unameFull(hostname string, p Persona) string {
	return fmt.Sprintf("Linux %s %s %s %s", hostname, p.KernelRelease, p.KernelVersion, p.Arch)
}

func unameOutput(rest, hostname string, p Persona) string {
	flags := ""
	for _, a := range splitArgs(rest) {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags += a[1:]
		}
	}
	if flags == "" {
		flags = "s"
	}
	if strings.Contains(flags, "a") {
		flags = "snrvm"
	}
	var parts []string
	if strings.Contains(flags, "s") {
		parts = append(parts, "Linux")
	}
	if strings.Contains(flags, "n") {
		parts = append(parts, hostname)
	}
	if strings.Contains(flags, "r") {
		parts = append(parts, p.KernelRelease)
	}
	if strings.Contains(flags, "v") {
		parts = append(parts, p.KernelVersion)
	}
	if strings.Contains(flags, "m") || strings.Contains(flags, "p") {
		parts = append(parts, p.Arch)
	}
	if strings.Contains(flags, "i") {
		parts = append(parts, p.Arch)
	}
	if strings.Contains(flags, "o") {
		parts = append(parts, "GNU/Linux")
	}
	if len(parts) == 0 {
		parts = append(parts, "Linux")
	}
	return strings.Join(parts, " ") + "\n"
}

func catOutput(args []string, s *Session) string {
	files := nonFlagArgs(args)
	if len(files) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range files {
		if content, ok := catFile(s.ResolvePath(f), s); ok {
			b.WriteString(content)
		} else {
			s.LastExit = 1
			b.WriteString(fmt.Sprintf("cat: %s: No such file or directory\n", f))
		}
	}
	return b.String()
}

func catFile(file string, s *Session) (string, bool) {
	username, hostname, p := s.Username, s.Hostname, s.Persona
	file = s.ResolvePath(file)
	if content, ok := s.Files[file]; ok {
		return content, true
	}
	switch {
	case strings.HasSuffix(file, "/dev/null") || file == "/dev/null":
		return "", true
	case isSystemBinaryPath(file):
		return fakeBinaryContent, true
	case strings.HasSuffix(file, "/.bashrc") || strings.HasSuffix(file, "/.profile"):
		return "# ~/.bashrc\nPATH=$PATH:/usr/local/bin\nalias ll='ls -la'\n", true
	case file == "/.dockerenv":
		return "", false
	case file == "/proc/1/cgroup":
		if p.Container == "kube" {
			return "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod7d9f8b6c5d_abcd.slice/cri-containerd-1234567890abcdef.scope\n", true
		}
		return "0::/init.scope\n", true
	case file == "/proc/1/cmdline":
		if p.Container != "" {
			return "/usr/local/bin/app\x00", true
		}
		return "/sbin/init\x00", true
	case strings.HasSuffix(file, "/run/secrets/kubernetes.io/serviceaccount/token") || strings.HasSuffix(file, "/var/run/secrets/kubernetes.io/serviceaccount/token"):
		if p.ServiceAccount {
			return canary.KubernetesToken + "\n", true
		}
		return "", false
	case strings.HasSuffix(file, "/secrets/kubernetes.io/serviceaccount/namespace"):
		if p.ServiceAccount {
			ns := p.KubeNamespace
			if ns == "" {
				ns = "default"
			}
			return ns + "\n", true
		}
		return "", false
	case strings.HasSuffix(file, "/secrets/kubernetes.io/serviceaccount/ca.crt"):
		if p.ServiceAccount {
			return "-----BEGIN CERTIFICATE-----\nMIIBszCCAVugAwIBAgIUHi9f4c2a7e1b6d4a8f\n-----END CERTIFICATE-----\n", true
		}
		return "", false
	case strings.Contains(file, "/etc/hostname") || strings.Contains(file, "/proc/sys/kernel/hostname"):
		return hostname + "\n", true
	case strings.Contains(file, "/etc/os-release") || strings.Contains(file, "/usr/lib/os-release"):
		return p.OSRelease, true
	case strings.Contains(file, "/etc/issue"):
		return prettyName(p) + " \\n \\l\n\n", true
	case strings.Contains(file, "/etc/lsb-release"):
		return fmt.Sprintf("DISTRIB_ID=%s\nDISTRIB_RELEASE=%s\nDISTRIB_CODENAME=%s\nDISTRIB_DESCRIPTION=%s\n", distroID(p), p.DistroRelease, "bookworm", prettyName(p)), true
	case strings.Contains(file, "/etc/debian_version"):
		if distroID(p) == "debian" || distroID(p) == "ubuntu" {
			return p.DistroRelease + "\n", true
		}
	case strings.Contains(file, "/etc/alpine-release"):
		if distroID(p) == "alpine" {
			return p.DistroRelease + "\n", true
		}
	case strings.Contains(file, "/etc/redhat-release") || strings.Contains(file, "/etc/centos-release"):
		if distroID(p) == "centos" {
			return prettyName(p) + "\n", true
		}
	case strings.Contains(file, "/etc/passwd"):
		return passwdContent(username), true
	case strings.Contains(file, "/etc/group"):
		return "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nsudo:x:27:\nvideo:x:44:\nrender:x:999:\n" + username + ":x:1000:\n", true
	case strings.Contains(file, "/etc/shadow"):
		return "root:*:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n" + username + ":$6$9f4c2a7e1b6d4a8f$abcdefghijklmnopqrstuvwx:19000:0:99999:7:::\n", true
	case strings.Contains(file, "/etc/sudoers"):
		return "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n" + username + " ALL=(ALL) NOPASSWD: ALL\n", true
	case strings.Contains(file, "/etc/hosts"):
		return fmt.Sprintf("127.0.0.1 localhost\n127.0.1.1 %s\n::1 localhost ip6-localhost ip6-loopback\n", hostname), true
	case strings.Contains(file, "/etc/resolv.conf"):
		return "nameserver 10.0.0.1\nsearch localdomain\n", true
	case strings.Contains(file, "/etc/ssh/sshd_config"):
		return "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nPubkeyAuthentication yes\nUsePAM yes\nX11Forwarding yes\n", true
	case strings.Contains(file, "/etc/crontab"):
		return "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n", true
	case strings.Contains(file, "/etc/apt/sources.list"):
		return "deb http://deb.debian.org/debian bookworm main\ndeb http://security.debian.org/debian-security bookworm-security main\n", true
	case strings.Contains(file, "/etc/machine-id"):
		return "0123456789abcdef0123456789abcdef\n", true
	case strings.Contains(file, "authorized_keys"):
		return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMockKeyMockKeyMockKeyMockKeyMockKey operator@vps\n", true
	case strings.Contains(file, "bash_history") || strings.Contains(file, "zsh_history"):
		if s.HistoryCleared {
			return "", false
		}
		return "ls -la\ncd /tmp\nuname -a\n", true
	case strings.Contains(file, "/var/spool/cron"):
		return "", true
	case strings.Contains(file, "/proc/cpuinfo"):
		var b strings.Builder
		for i := range p.CPUs {
			fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: %s\nmodel name\t: %s\ncpu MHz\t\t: 2400.000\ncache size\t: 16384 KB\nphysical id\t: 0\ncore id\t\t: %d\ncpu cores\t: %d\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx lm constant_tsc rep_good nopl cpuid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand lahf_lm\n\n", i, cpuVendor(p), p.CPUModel, i, p.CPUs)
		}
		return b.String(), true
	case strings.Contains(file, "/proc/version"):
		return fmt.Sprintf("Linux version %s (debian-kernel@lists.debian.org) (gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) %s\n", p.KernelRelease, p.KernelVersion), true
	case strings.Contains(file, "/proc/uptime"):
		return fmt.Sprintf("%.2f %.2f\n", p.UptimeSeconds, p.UptimeSeconds-1.5), true
	case strings.Contains(file, "/proc/loadavg"):
		return "0.12 0.08 0.06 1/234 5678\n", true
	case strings.Contains(file, "/proc/meminfo"):
		totalKB := p.MemTotalMB * 1024
		freeKB := totalKB / 4
		return fmt.Sprintf("MemTotal:       %d kB\nMemFree:        %d kB\nMemAvailable:   %d kB\nBuffers:          8192 kB\nCached:         131072 kB\nSwapCached:          0 kB\nActive:         262144 kB\nInactive:       131072 kB\nSwapTotal:           0 kB\n", totalKB, freeKB, freeKB+65536), true
	case strings.Contains(file, "/proc/mounts"):
		return "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n", true
	case strings.Contains(file, "/proc/net/tcp"):
		return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1\n", true
	case strings.Contains(file, "/proc/net/route"):
		return "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n", true
	case strings.Contains(file, "/proc/net/arp"):
		return "IP address       HW type     Flags       HW address            Mask     Device\n10.0.0.1         0x1         0x2         02:42:0a:00:00:01     *        eth0\n", true
	case strings.Contains(file, "/proc/sys/kernel/osrelease"):
		return p.KernelRelease + "\n", true
	case strings.Contains(file, "/proc/self/status"):
		uid := "1000\t1000\t1000\t1000"
		cap := "0000000000000000"
		if isRoot(username) {
			uid = "0\t0\t0\t0"
			cap = "0000003fffffffff"
		}
		return fmt.Sprintf("Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t1402\nPid:\t1402\nPPid:\t1350\nUid:\t%s\nGid:\t%s\nCapEff:\t%s\n", uid, uid, cap), true
	case strings.Contains(file, "/sys/class/net/eth0/address"):
		return "02:42:0a:00:00:05\n", true
	case strings.Contains(file, "/sys/class/dmi/id/product_uuid"):
		return "4c4c4544-005a-3510-8054-b7c04f4d3632\n", true
	case strings.Contains(file, "/proc/partitions"):
		return "major minor  #blocks  name\n\n   8        0   41943040 sda\n   8        1   41942016 sda1\n", true
	case strings.Contains(file, "/var/log/auth.log"):
		return fmt.Sprintf("Jan 15 12:34:56 %s sshd[432]: Accepted password for %s from 1.2.3.4 port 51234 ssh2\n", hostname, username), true
	}
	return "", false
}

func passwdContent(username string) string {
	line := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
	if username != "root" {
		line += fmt.Sprintf("%s:x:1000:1000:%s:/home/%s:/bin/bash\n", username, username, username)
	}
	return line
}

func cpuVendor(p Persona) string {
	if strings.Contains(p.CPUModel, "AMD") {
		return "AuthenticAMD"
	}
	return "GenuineIntel"
}

func lscpuOutput(p Persona) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Architecture:          %s\n", p.Arch)
	b.WriteString("CPU op-mode(s):        32-bit, 64-bit\nByte Order:            Little Endian\n")
	fmt.Fprintf(&b, "CPU(s):                %d\nOn-line CPU(s) list:   0-%d\n", p.CPUs, p.CPUs-1)
	fmt.Fprintf(&b, "Thread(s) per core:    1\nCore(s) per socket:    %d\nSocket(s):             1\n", p.CPUs)
	if strings.Contains(p.CPUModel, "AMD") {
		b.WriteString("Vendor ID:             AuthenticAMD\n")
	} else {
		b.WriteString("Vendor ID:             GenuineIntel\n")
	}
	fmt.Fprintf(&b, "Model name:            %s\n", p.CPUModel)
	fmt.Fprintf(&b, "Virtualization:        VT-x\nHypervisor vendor:     %s\nVirtualization type:   full\n", p.Virt)
	b.WriteString("L1d cache:             32K\nL1i cache:             32K\nL2 cache:              256K\nL3 cache:              8192K\n")
	return b.String()
}

func lspciOutput(rest string, p Persona) string {
	if strings.Contains(rest, "VGA") && hasFlag(splitArgs(rest), "c") {
		if p.GPUVendor != "" {
			return "1\n"
		}
		return "0\n"
	}
	if strings.Contains(rest, "3D") {
		if line := gpu3DLspciLine(p); line != "" {
			return line + "\n"
		}
		return ""
	}
	if strings.Contains(rest, "VGA") || strings.Contains(rest, "Radeon") {
		if p.GPUVendor != "" {
			return gpuLspciLine(p) + "\n"
		}
		return ""
	}
	lines := []string{
		"00:00.0 Host bridge: Intel Corporation 8th Gen Core Processor Host Bridge/DRAM Registers (rev 07)",
	}
	gpuLine := gpuLspciLine(p)
	lines = append(lines, gpuLine)
	if !strings.Contains(gpuLine, "3D controller") {
		if line := gpu3DLspciLine(p); line != "" {
			lines = append(lines, line)
		}
	}
	lines = append(lines,
		"02:00.0 VGA compatible controller: Advanced Micro Devices, Inc. [AMD/ATI] Ellesmere [Radeon RX 580]",
		"00:14.0 USB controller: Intel Corporation 200 Series/Z370 Chipset Family USB 3.0 xHCI Controller",
		"00:16.0 Communication controller: Intel Corporation 200 Series PCH CSME HECI",
		"00:17.0 SATA controller: Intel Corporation 200 Series PCH SATA controller [AHCI mode]",
		"00:1f.0 ISA bridge: Intel Corporation 200 Series PCH LPC/eSPI Controller",
		"00:1f.6 Ethernet controller: Intel Corporation Ethernet Connection (2) I219-V",
	)
	return strings.Join(lines, "\n") + "\n"
}

func gpu3DLspciLine(p Persona) string {
	switch p.GPUVendor {
	case "nvidia":
		name := strings.TrimPrefix(p.GPUModel, "NVIDIA ")
		return "03:00.0 3D controller: NVIDIA Corporation " + name + " (rev a1)"
	case "amd":
		return "03:00.0 3D controller: " + p.GPUModel
	default:
		return ""
	}
}

func gpuLspciLine(p Persona) string {
	switch p.GPUVendor {
	case "nvidia":
		name := strings.TrimPrefix(p.GPUModel, "NVIDIA ")
		if strings.Contains(p.GPUModel, "Tesla") {
			return "01:00.0 3D controller: NVIDIA Corporation " + name + " (rev a1)"
		}
		return "01:00.0 VGA compatible controller: NVIDIA Corporation " + name + " (rev a1)"
	case "amd":
		return "01:00.0 VGA compatible controller: " + p.GPUModel
	case "intel":
		return "00:02.0 VGA compatible controller: " + p.GPUModel
	default:
		return "00:02.0 VGA compatible controller: Intel Corporation UHD Graphics 630"
	}
}

func nvidiaOutput(rest string, p Persona) string {
	if p.GPUVendor != "nvidia" {
		return "bash: nvidia-smi: command not found\n"
	}
	if strings.Contains(rest, "-L") || strings.Contains(rest, "list-gpus") {
		return "GPU 0: " + p.GPUModel + " (UUID: GPU-12345678-1234-1234-1234-123456789abc)\n" +
			"GPU 1: " + p.GPUModel + " (UUID: GPU-abcdef01-2345-6789-abcd-ef0123456789)\n"
	}
	if strings.Contains(rest, "query-gpu") {
		return p.GPUModel + "\n" + p.GPUModel + "\n"
	}
	if strings.Contains(rest, "grep . -c") || (strings.Contains(rest, "Product Name") && strings.Contains(rest, "-c")) {
		return "2\n"
	}
	brand := "GeForce"
	memMiB := 8192
	switch {
	case strings.Contains(p.GPUModel, "A100"):
		brand = "A100"
		memMiB = 81920
	case strings.Contains(p.GPUModel, "H100"):
		brand = "H100"
		memMiB = 81920
	case strings.Contains(p.GPUModel, "Tesla"):
		brand = "Tesla"
	}
	gpuBlock := func(addr string) string {
		return "GPU 00000000:" + addr + "\n" +
			"    Product Name                    : " + p.GPUModel + "\n" +
			"    Product Brand                   : " + brand + "\n" +
			"    Display Mode                    : Disabled\n" +
			"    Temperature                     : 42 C\n" +
			"    Power Draw                      : 34.20 W\n" +
			fmt.Sprintf("    Memory Usage                    : 512MiB / %dMiB\n", memMiB) +
			"    Utilization                     : GPU 0 %, Memory 2 %\n"
	}
	return "==============NVSMI LOG==============\nTimestamp                           Sat Dec 19 01:00:00 2026\nDriver Version: 535.129.03       CUDA Version: 12.2\nAttached GPUs                       : 2\n" +
		gpuBlock("01:00.0") + gpuBlock("03:00.0")
}

func isBinaryData(data string) bool {
	if data == "" {
		return false
	}
	if strings.HasPrefix(data, "\x7fELF") || strings.HasPrefix(data, "MZ") {
		return true
	}
	n := len(data)
	if n > 512 {
		n = 512
	}
	ctrl := 0
	for i := 0; i < n; i++ {
		c := data[i]
		if c == 0 {
			return true
		}
		if c < 0x09 || (c > 0x0d && c < 0x20 && c != 0x1b) {
			ctrl++
		}
	}
	return ctrl*10 > n
}

func urlBaseName(u string) string {
	parsed, err := url.Parse(u)
	if err == nil {
		if base := pathpkg.Base(strings.Trim(parsed.Path, "/")); base != "" && base != "." && base != "/" {
			return base
		}
	}
	return "index.html"
}

func fakePayload(u, seg string) string {
	if strings.HasSuffix(u, ".sh") || strings.Contains(seg, "| sh") || strings.Contains(seg, "| bash") || strings.Contains(seg, "|sh") || strings.Contains(seg, "sh -s") {
		return "#!/bin/sh\nexit 0\n"
	}
	if strings.Contains(u, ".json") {
		return `{"ok":true,"status":"ok"}` + "\n"
	}
	if strings.Contains(u, ".txt") || strings.Contains(u, ".py") {
		return "#!/usr/bin/env python3\nprint('ok')\n"
	}
	base := urlBaseName(u)
	lowBase := strings.ToLower(base)
	lowURL := strings.ToLower(u)
	if strings.HasSuffix(lowBase, ".gz") || strings.HasSuffix(lowURL, ".gz") {
		return "\x1f\x8b\x08\x00GZIP-1.0\n"
	}
	if strings.HasSuffix(u, ".bin") || strings.Contains(lowURL, "mirai") || strings.Contains(lowURL, "xmrig") ||
		strings.Contains(lowBase, "bot_") || strings.HasPrefix(lowBase, "bot") || strings.HasPrefix(lowBase, "b.") {
		return "\x7fELF\x02\x01\x01\x00ELF-PAYLOAD\n"
	}
	if base != "index.html" && !strings.Contains(base, ".") {
		return "\x7fELF\x02\x01\x01\x00ELF-PAYLOAD\n"
	}
	return "<html><head><title>Welcome</title></head><body>Welcome to nginx!</body></html>\n"
}

func (s *Session) fetchPayload(rawURL, suggestedName, source, seg string) (string, int64) {
	if s.Downloader != nil {
		if content, size, err := s.Downloader.Download(s.RemoteIP, rawURL, suggestedName, source); err == nil && size > 0 {
			return string(content), size
		}
	}
	payload := fakePayload(rawURL, seg)
	return payload, int64(len(payload))
}

func curlOutput(seg string, args []string, s *Session) string {
	if strings.Contains(seg, "ipinfo.io/org") {
		return "AS15169 Google LLC\n"
	}
	if strings.Contains(seg, "ipinfo.io/ip") || strings.Contains(seg, "ifconfig.me") || strings.Contains(seg, "icanhazip.com") || strings.Contains(seg, "api.ipify.org") {
		return "198.51.100.23\n"
	}
	u := findURL(args)
	if u == "" {
		return "curl: try 'curl --help' or 'curl --manual' for more information\n"
	}
	quiet := hasFlag(args, "s") || hasFlag(args, "S") || strings.Contains(seg, "--silent")
	outputFile := flagValue(args, "-o", "--output")
	if outputFile == "" && (hasFlag(args, "O") || strings.Contains(seg, "--remote-name")) {
		outputFile = urlBaseName(u)
	}
	suggested := outputFile
	if suggested == "" || suggested == "-" {
		suggested = urlBaseName(u)
	}
	payload, payloadSize := s.fetchPayload(u, suggested, "curl", seg)
	if outputFile != "" && outputFile != "-" {
		s.WriteFile(outputFile, payload, false)
		if quiet {
			return ""
		}
		return fmt.Sprintf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100  %d  100  %d    0     0   1234      0 --:--:-- --:--:-- --:--:--  %d\n", payloadSize, payloadSize, payloadSize)
	}
	return payload
}

func wgetOutput(seg string, args []string, s *Session) string {
	u := findURL(args)
	if u == "" {
		return "BusyBox v1.36.1 (2024-01-15 12:00:00 UTC) multi-call binary.\nUsage: wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR] [--post-data STR | --post-file FILE] [-Y on/off] [-P DIR] [-U AGENT] [-T SEC] URL...\n\nwget: missing URL\n"
	}
	quiet := hasFlag(args, "q") || strings.Contains(seg, "--quiet")
	outputTarget := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-O" || a == "--output-document" {
			if i+1 < len(args) {
				outputTarget = args[i+1]
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "-O") && len(a) > 2 {
			outputTarget = a[2:]
		}
		if strings.HasPrefix(a, "--output-document=") {
			outputTarget = strings.TrimPrefix(a, "--output-document=")
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && a != "-O" {
			if k := strings.IndexByte(a[1:], 'O'); k >= 0 {
				rest := a[1+k+1:]
				if rest == "" && i+1 < len(args) {
					outputTarget = args[i+1]
					i++
				} else if rest != "" {
					outputTarget = rest
				}
			}
		}
	}
	parseURL, err := url.Parse(u)
	host := "example.com"
	port := ""
	scheme := "http"
	pathBase := "index.html"
	if err == nil && parseURL.Host != "" {
		host = parseURL.Hostname()
		port = parseURL.Port()
		if parseURL.Scheme != "" {
			scheme = parseURL.Scheme
		}
		if p := strings.Trim(parseURL.Path, "/"); p != "" {
			parts := strings.Split(p, "/")
			pathBase = parts[len(parts)-1]
		}
	}
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	suggested := outputTarget
	if suggested == "" || suggested == "-" {
		suggested = pathBase
	}
	payload, payloadSize := s.fetchPayload(u, suggested, "wget", seg)
	if outputTarget == "-" {
		return payload
	}
	if outputTarget == "" {
		outputTarget = pathBase
	}
	s.WriteFile(outputTarget, payload, false)
	if quiet {
		return ""
	}
	if outputTarget != "" {
		var b strings.Builder
		fmt.Fprintf(&b, "--2026-12-19 12:34:56--  %s\n", u)
		resolved := "93.184.216.34"
		if net.ParseIP(host) != nil {
			resolved = host
		} else {
			fmt.Fprintf(&b, "Resolving %s... %s\n", host, resolved)
		}
		if resolved == host && port == "80" && scheme == "http" {
			fmt.Fprintf(&b, "Connecting to %s... connected.\n", host)
		} else {
			fmt.Fprintf(&b, "Connecting to %s|%s|:%s... connected.\n", host, resolved, port)
		}
		fmt.Fprintf(&b, "HTTP request sent, awaiting response... 200 OK\nLength: %d [application/octet-stream]\nSaving to: '%s'\n\n%s 100%%[===================>] %d  --.-KB/s    in 0s\n\n2026-12-19 12:34:56 (12.3 MB/s) - '%s' saved [%d/%d]\n", payloadSize, outputTarget, pathBase, payloadSize, outputTarget, payloadSize, payloadSize)
		return b.String()
	}
	return ""
}

func findURL(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			return a
		}
	}
	for i, a := range args {
		if (a == "-o" || a == "-O" || a == "--url") && i+1 < len(args) {
			if strings.HasPrefix(args[i+1], "http") {
				return args[i+1]
			}
		}
	}
	return ""
}

func flagValue(args []string, short, long string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == short || a == long {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, long+"=") {
			return strings.TrimPrefix(a, long+"=")
		}
		if strings.HasPrefix(a, short) && len(a) > len(short) && !strings.HasPrefix(a, "--") {
			return a[len(short):]
		}
	}
	return ""
}

func ipOutput(rest string, p Persona) string {
	ip := personaIP(p)
	switch {
	case strings.Contains(rest, " r ") || strings.Contains(rest, " route"):
		return "10.0.0.0/24 dev eth0 proto kernel scope link src " + ip + "\n"
	case strings.Contains(rest, " addr") || strings.Contains(rest, " a ") || rest == "a":
		return "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    link/ether 02:42:0a:00:00:05 brd ff:ff:ff:ff:ff:ff\n    inet " + ip + "/24 brd 10.0.0.255 scope global eth0\n"
	default:
		return "1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0: <BROADCAST,UP> mtu 1500\n"
	}
}

func freeOutput(p Persona) string {
	total := p.MemTotalMB
	used := total * 3 / 10
	free := total / 2
	return fmt.Sprintf("              total        used        free      shared  buff/cache   available\nMem:      %7d     %7d     %7d        %4d     %7d     %7d\nSwap:             0           0           0\n", total, used, free, total/64, total/5, free+total/5)
}

func dfOutput(p Persona) string {
	return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        40G   12G   26G  32% /\ntmpfs           " +
		fmt.Sprintf("%dM", p.MemTotalMB/2) + "     0M    ...   0% /run\n/dev/shm        " + fmt.Sprintf("%dM", p.MemTotalMB/4) + "     0M   ...   0% /dev/shm\n"
}

const fakeBinaryContent = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00>\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00/lib64/ld-linux-x86-64.so.2\x00libc.so.6\x00libpcre2-8.so.0\x00libselinux.so.1\x00GNU\x00"

const (
	simulatedBotID  = "b7f3a9c2e4d1a8f65c0e9d7b3a2f1c4d"
	simulatedBotPID = "1835379"
)

func isBotPayloadPath(abs string) bool {
	dir := pathpkg.Dir(abs)
	if dir != "/tmp" && dir != "/var/tmp" && dir != "/dev/shm" {
		return false
	}
	base := pathpkg.Base(abs)
	return base == "b" || strings.HasPrefix(base, "b.") || strings.HasPrefix(base, "b_") || strings.HasPrefix(base, "bot")
}

func (s *Session) simulatePayloadRun(abs string) {
	if !isBotPayloadPath(abs) {
		return
	}
	if _, exists := s.Files["/tmp/.botid"]; !exists {
		s.Files["/tmp/.botid"] = simulatedBotID + "\n"
	}
	if _, exists := s.Files["/tmp/.botpid"]; !exists {
		s.Files["/tmp/.botpid"] = simulatedBotPID + "\n"
	}
	base := pathpkg.Base(abs)
	if _, exists := s.Processes[base]; !exists {
		if pid, err := strconv.Atoi(simulatedBotPID); err == nil {
			s.Processes[base] = pid
		}
	}
}

func isSystemBinaryPath(file string) bool {
	for _, prefix := range []string{"/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/"} {
		if strings.HasPrefix(file, prefix) && len(file) > len(prefix) && !strings.Contains(strings.TrimPrefix(file, prefix), "/") {
			return true
		}
	}
	return false
}

func parseDDSize(v string) int64 {
	v = strings.TrimSpace(strings.ToLower(v))
	mult := int64(1)
	for _, suffix := range []struct {
		s string
		m int64
	}{
		{"gib", 1 << 30}, {"gb", 1 << 30}, {"g", 1 << 30},
		{"mib", 1 << 20}, {"mb", 1 << 20}, {"m", 1 << 20},
		{"kib", 1 << 10}, {"kb", 1 << 10}, {"k", 1 << 10},
	} {
		if strings.HasSuffix(v, suffix.s) {
			v = strings.TrimSuffix(v, suffix.s)
			mult = suffix.m
			break
		}
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return int64(n) * mult
}

func ddOutput(args []string, s *Session) string {
	bs := int64(512)
	count := int64(1)
	inFile, outFile := "", ""
	statusNone := false
	for _, a := range args {
		kv := strings.SplitN(a, "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "bs":
			if n := parseDDSize(kv[1]); n > 0 {
				bs = n
			}
		case "count":
			if n := parseDDSize(kv[1]); n > 0 {
				count = n
			}
		case "if":
			inFile = kv[1]
		case "of":
			outFile = kv[1]
		case "status":
			if kv[1] == "none" {
				statusNone = true
			}
		}
	}
	if count <= 0 || bs <= 0 {
		return ""
	}
	size := bs * count
	if size <= 0 || size/bs != count {
		size = 64 << 10
		count = 1
	}
	var payload string
	if inFile != "" && inFile != "/dev/zero" && inFile != "/dev/urandom" && inFile != "/dev/random" {
		data, ok := s.ReadFile(inFile)
		if !ok {
			if builtin, bok := catFile(inFile, s); bok {
				data, ok = builtin, true
			}
		}
		if !ok {
			s.LastExit = 1
			return "dd: failed to open '" + inFile + "': No such file or directory\n"
		}
		payload = data
		if int64(len(payload)) > size {
			payload = payload[:size]
		}
	}
	if payload == "" {
		n := size
		if n > 64<<10 {
			n = 64 << 10
		}
		payload = strings.Repeat("\x00", int(n))
	}
	toStdout := outFile == "" || outFile == "-" || outFile == "/dev/stdout"
	if !toStdout && outFile != "/dev/null" {
		s.WriteFile(outFile, payload, false)
	}
	var out strings.Builder
	if toStdout {
		out.WriteString(payload)
	}
	if !statusNone {
		fmt.Fprintf(&out, "%d+0 records in\n%d+0 records out\n%d bytes copied, 0.001 s, 12.3 MB/s\n", count, count, size)
	}
	return out.String()
}

func describeFile(path string, data string) string {
	switch {
	case strings.HasPrefix(data, "\x7fELF"):
		return "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped"
	case strings.HasPrefix(data, "#!"):
		return "POSIX shell script, ASCII text executable"
	case data == "":
		return "empty"
	case !strings.ContainsFunc(data, func(r rune) bool { return r < 0x20 && r != '\n' && r != '\r' && r != '\t' }):
		return "ASCII text"
	default:
		return "data"
	}
}

func fileOutput(args []string, s *Session) string {
	files := nonFlagArgs(args)
	if len(files) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range files {
		abs := s.ResolvePath(f)
		if data, ok := s.Files[abs]; ok {
			b.WriteString(f + ": " + describeFile(abs, data) + "\n")
			continue
		}
		if content, ok := catFile(abs, s); ok {
			if abs == "/dev/null" {
				b.WriteString(f + ": empty\n")
			} else {
				b.WriteString(f + ": " + describeFile(abs, content) + "\n")
			}
			continue
		}
		s.LastExit = 1
		b.WriteString(f + ": cannot open `" + f + "' (No such file or directory)\n")
	}
	return b.String()
}

func hexdumpOutput(args []string, s *Session) string {
	limit := -1
	skip := 0
	format := ""
	canonical := false
	file := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-e" && i+1 < len(args):
			format = args[i+1]
			i++
		case strings.HasPrefix(a, "-e") && len(a) > 2:
			format = a[2:]
		case a == "-n" && i+1 < len(args):
			limit, _ = strconv.Atoi(args[i+1])
			i++
		case strings.HasPrefix(a, "-n") && len(a) > 2:
			limit, _ = strconv.Atoi(a[2:])
		case a == "-s" && i+1 < len(args):
			skip, _ = strconv.Atoi(args[i+1])
			i++
		case strings.HasPrefix(a, "-s") && len(a) > 2:
			skip, _ = strconv.Atoi(a[2:])
		case a == "-C":
			canonical = true
		case strings.HasPrefix(a, "-"):
		default:
			file = a
		}
	}
	if file == "" {
		return ""
	}
	content, ok := catFile(s.ResolvePath(file), s)
	if !ok {
		s.LastExit = 1
		return "hexdump: " + file + ": No such file or directory\n"
	}
	data := []byte(content)
	if skip > 0 {
		if skip >= len(data) {
			return ""
		}
		data = data[skip:]
	}
	if limit >= 0 && limit < len(data) {
		data = data[:limit]
	}
	if !canonical && format != "" && strings.Contains(format, "%c") {
		return string(data)
	}
	var b strings.Builder
	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		fmt.Fprintf(&b, "%08x  ", i)
		for j := i; j < i+16; j++ {
			if j < end {
				fmt.Fprintf(&b, "%02x ", data[j])
			} else {
				b.WriteString("   ")
			}
			if j == i+7 {
				b.WriteByte(' ')
			}
		}
		if canonical {
			b.WriteString(" |")
			for j := i; j < end; j++ {
				c := data[j]
				if c >= 0x20 && c < 0x7f {
					b.WriteByte(c)
				} else {
					b.WriteByte('.')
				}
			}
			b.WriteString("|")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func readlinkOutput(args []string, s *Session) string {
	files := nonFlagArgs(args)
	if len(files) == 0 {
		return ""
	}
	f := files[len(files)-1]
	if strings.HasPrefix(f, "/proc/") && strings.HasSuffix(f, "/exe") {
		return "/usr/bin/python3\n"
	}
	abs := s.ResolvePath(f)
	if content, ok := catFile(abs, s); ok {
		_ = content
		return abs + "\n"
	}
	s.LastExit = 1
	return "readlink: " + f + ": No such file or directory\n"
}

func (s *Session) removePath(abs string) {
	if abs == "/" {
		return
	}
	delete(s.Files, abs)
	delete(s.Dirs, abs)
	prefix := abs + "/"
	for f := range s.Files {
		if strings.HasPrefix(f, prefix) {
			delete(s.Files, f)
		}
	}
	for d := range s.Dirs {
		if strings.HasPrefix(d, prefix) {
			delete(s.Dirs, d)
		}
	}
}

func isKnownServiceProcess(name string) bool {
	switch name {
	case "cache", "redis", "nginx", "containerd":
		return true
	}
	return false
}

func isRivalMinerProcess(name string) bool {
	switch name {
	case "Opera", "cnrig", "java", "xmrig":
		return true
	}
	return false
}

func (s *Session) pidofOutput(args []string) string {
	for _, a := range nonFlagArgs(args) {
		if pid, ok := s.Processes[a]; ok {
			return fmt.Sprintf("%d\n", pid)
		}
		if isKnownServiceProcess(a) {
			return "1234\n"
		}
	}
	return ""
}

func prettyName(p Persona) string {
	for _, line := range strings.Split(p.OSRelease, "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	return "Linux"
}

func distroID(p Persona) string {
	for _, line := range strings.Split(p.OSRelease, "\n") {
		if strings.HasPrefix(line, "ID=") {
			return strings.Trim(strings.TrimPrefix(line, "ID="), "\"")
		}
	}
	return "linux"
}

func lsOutput(args []string, s *Session) string {
	paths := nonFlagArgs(args)
	path := s.Cwd
	if len(paths) > 0 {
		path = s.ResolvePath(paths[len(paths)-1])
	}
	long := hasFlag(args, "l")
	all := hasFlag(args, "a")
	home := s.Home
	name := pathpkg.Base(path)
	if content, ok := s.Files[path]; ok {
		if long {
			return fmt.Sprintf("-rw-r--r-- 1 root root %d Jan 15 12:00 %s\n", len(content), name)
		}
		return name + "\n"
	}
	base := ""
	switch {
	case strings.Contains(path, "/var/run") || (long && strings.Contains(path, "var/run")):
		base = "total 12\ndrwxr-xr-x 12 root root 300 Jan 15 12:34 .\ndrwxr-xr-x 5 root root 4096 Jan 14 10:00 ..\n-rw-r--r-- 1 root root 0 Jan 15 12:00 gcc.pid\ndrwxr-xr-x 2 root root 60 Jan 15 12:00 sshd\n"
	case strings.HasPrefix(path, "/tmp"):
		if long {
			base = "total 8\ndrwxrwxrwt 12 root root 4096 Jan 15 12:34 .\ndrwxr-xr-x 5 root root 4096 Jan 14 10:00 ..\n-rw-r--r-- 1 root root 1234 Jan 15 12:00 meow\n"
		} else {
			base = "systemd-private-4f2a\n.X11-unix\nmeow\n"
		}
	case strings.Contains(path, "/dev/shm"):
		if long {
			base = "total 0\ndrwxrwxrwt 2 root root 40 Jan 15 12:00 .\ndrwxr-xr-x 5 root root 4096 Jan 14 10:00 ..\n"
		}
	case strings.Contains(path, ".ssh"):
		base = "total 8\ndrwx------ 2 root root 4096 Jan 15 12:00 .\ndrwx------ 8 root root 4096 Jan 14 10:00 ..\n-rw------- 1 root root 1679 Jan 14 10:00 id_rsa\n-rw-r--r-- 1 root root 391 Jan 14 10:00 id_rsa.pub\n-rw-r--r-- 1 root root 573 Jan 15 12:00 authorized_keys\n-rw-r--r-- 1 root root 222 Jan 14 10:00 known_hosts\n"
	case path == "/etc":
		if long {
			base = "total 24\ndrwxr-xr-x 1 root root 4096 Jan 15 12:00 .\n-rw-r--r-- 1 root root 1234 Jan 15 12:00 hostname\n-rw-r--r-- 1 root root 5678 Jan 15 12:00 hosts\n-rw-r--r-- 1 root root 1200 Jan 15 12:00 passwd\n-rw-r--r-- 1 root root 9012 Jan 15 12:00 os-release\n"
		} else {
			base = "hostname  hosts  os-release  passwd  shadow  ssh\n"
		}
	case path == "/":
		base = "total 64\ndrwxr-xr-x 5 root root 4096 Jan 15 12:00 .\nlrwxrwxrwx 1 root root 7 Jan 14 10:00 bin -> usr/bin\ndrwxr-xr-x 2 root root 4096 Jan 14 10:00 home\ndrwxr-xr-x 2 root root 4096 Jan 14 10:00 root\n"
	case path == "/root" || path == home || path == "":
		if all || long {
			base = "total 28\ndrwx------ 8 root root 4096 Jan 15 12:00 .\ndrwxr-xr-x 5 root root 4096 Jan 14 10:00 ..\n-rw-r--r-- 1 root root 571 Jan 14 10:00 .bashrc\n-rw-r--r-- 1 root root 161 Jan 14 10:00 .profile\ndrwx------ 2 root root 4096 Jan 15 12:00 .ssh\n"
		} else {
			base = ".bashrc  .profile  .ssh\n"
		}
	case strings.Contains(path, "/home"):
		base = "user\n"
	case strings.Contains(path, "/opt"):
		base = ""
	case strings.Contains(path, "/usr/bin"):
		base = "bash  curl  gcc  grep  nc  perl  python3  scp  ssh  systemctl  wget  which\n"
	case path == "/run/secrets/kubernetes.io/serviceaccount" || path == "/var/run/secrets/kubernetes.io/serviceaccount":
		base = "ca.crt  namespace  token\n"
	default:
		if len(s.CustomDirEntries(path)) == 0 {
			if all || long {
				base = "total 0\ndrwxr-xr-x 2 root root 4096 Jan 15 12:00 .\ndrwxr-xr-x 3 root root 4096 Jan 14 10:00 ..\n"
			}
		}
	}
	entries := s.CustomDirEntries(path)
	if len(entries) == 0 {
		return base
	}
	if long {
		var b strings.Builder
		if base != "" && strings.HasPrefix(base, "total") {
			b.WriteString(base)
		} else if base != "" {
			b.WriteString(base)
		}
		for _, e := range entries {
			abs := pathpkg.Join(path, e)
			if content, ok := s.Files[abs]; ok {
				fmt.Fprintf(&b, "-rw-r--r-- 1 root root %d Jan 15 12:00 %s\n", len(content), e)
			} else {
				fmt.Fprintf(&b, "drwxr-xr-x 2 root root 4096 Jan 15 12:00 %s/\n", e)
			}
		}
		return b.String()
	}
	var b strings.Builder
	if base != "" {
		b.WriteString(base)
		if !strings.HasSuffix(base, "\n") {
			b.WriteString("\n")
		}
	}
	for _, e := range entries {
		abs := pathpkg.Join(path, e)
		if s.Dirs[abs] {
			e += "/"
		}
		b.WriteString(e + "\n")
	}
	return b.String()
}

func applyGrep(input string, args []string) string {
	ignore := hasFlag(args, "i")
	count := hasFlag(args, "c")
	invert := hasFlag(args, "v")
	only := hasFlag(args, "o")
	quiet := hasFlag(args, "q")
	num := hasFlag(args, "n")
	var pattern string
	flagsDone := false
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && !flagsDone {
			if a == "--" {
				flagsDone = true
			}
			continue
		}
		if pattern == "" {
			pattern = a
		}
	}
	if pattern == "" {
		return input
	}
	reStr := pattern
	if ignore {
		reStr = "(?i)" + reStr
	}
	re, err := regexp.Compile(reStr)
	if err != nil {
		re, _ = regexp.Compile(regexp.QuoteMeta(pattern))
	}
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	var matched []string
	for _, ln := range lines {
		if ln == "" && input == "" {
			continue
		}
		ok := re.MatchString(ln)
		if invert {
			ok = !ok
		}
		if only {
			for _, m := range re.FindAllString(ln, -1) {
				matched = append(matched, m)
			}
			continue
		}
		if ok {
			matched = append(matched, ln)
		}
	}
	if quiet {
		return ""
	}
	if count {
		return strconv.Itoa(len(matched)) + "\n"
	}
	if len(matched) == 0 {
		return ""
	}
	if num {
		// best-effort line numbers are not tracked; just output lines
	}
	return strings.Join(matched, "\n") + "\n"
}

func applyAwk(input string, args []string) string {
	if input == "" {
		return ""
	}
	delim := ""
	var script string
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "-F" && i+1 < len(args) {
			delim = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "-F") && len(a) > 2 {
			delim = a[2:]
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if script == "" {
			script = a
		}
	}
	if script == "" {
		return input
	}
	isPrintf := strings.Contains(script, "printf")
	if !strings.Contains(script, "print") && !isPrintf {
		return input
	}
	fieldRe := regexp.MustCompile(`\$[0-9]+`)
	tokens := fieldRe.FindAllString(script, -1)
	if len(tokens) == 0 {
		return input
	}
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	var outLines []string
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		var fields []string
		if delim != "" {
			fields = strings.Split(ln, delim)
		} else {
			fields = strings.Fields(ln)
		}
		vals := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			n, _ := strconv.Atoi(tok[1:])
			if n == 0 {
				vals = append(vals, ln)
				continue
			}
			if n >= 1 && n <= len(fields) {
				vals = append(vals, fields[n-1])
			}
		}
		if isPrintf {
			outLines = append(outLines, strings.Join(vals, ""))
		} else {
			outLines = append(outLines, strings.Join(vals, " "))
		}
	}
	if isPrintf {
		if strings.Contains(script, `\n`) {
			return strings.Join(outLines, "\n") + "\n"
		}
		return strings.Join(outLines, "")
	}
	return strings.Join(outLines, "\n") + "\n"
}

func applyHeadTail(input string, args []string, head bool) string {
	n := 10
	bytesMode := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-n" && i+1 < len(args) {
			if v, err := strconv.Atoi(strings.TrimPrefix(args[i+1], "+")); err == nil {
				n = v
			}
			i++
			continue
		}
		if a == "-c" && i+1 < len(args) {
			if v, err := strconv.Atoi(args[i+1]); err == nil {
				n = v
			}
			bytesMode = true
			i++
			continue
		}
		if strings.HasPrefix(a, "-n") && len(a) > 2 {
			if v, err := strconv.Atoi(a[2:]); err == nil {
				n = v
			}
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			if v, err := strconv.Atoi(a[1:]); err == nil {
				n = v
			}
		}
	}
	if bytesMode {
		if len(input) > n {
			return input[:n]
		}
		return input
	}
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	if n < 0 {
		n = 0
	}
	if head {
		if n > len(lines) {
			n = len(lines)
		}
		if n == 0 {
			return ""
		}
		return strings.Join(lines[:n], "\n") + "\n"
	}
	if n > len(lines) {
		n = len(lines)
	}
	if n == 0 {
		return ""
	}
	return strings.Join(lines[len(lines)-n:], "\n") + "\n"
}

type cutRange struct {
	from int
	to   int
}

func parseCutRanges(spec string) []cutRange {
	var ranges []cutRange
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.IndexByte(part, '-'); idx >= 0 {
			from, _ := strconv.Atoi(part[:idx])
			if from < 1 {
				continue
			}
			to := 0
			if rest := strings.TrimSpace(part[idx+1:]); rest != "" {
				to, _ = strconv.Atoi(rest)
				if to < 1 {
					continue
				}
			}
			ranges = append(ranges, cutRange{from: from, to: to})
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n > 0 {
			ranges = append(ranges, cutRange{from: n, to: n})
		}
	}
	if len(ranges) == 0 {
		ranges = append(ranges, cutRange{from: 1, to: 1})
	}
	return ranges
}

func applyCut(input string, args []string) string {
	delim := "\t"
	fieldSpec := "1"
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "-d" && i+1 < len(args) {
			delim = args[i+1]
			i++
		} else if strings.HasPrefix(a, "-d") && len(a) > 2 {
			delim = a[2:]
		} else if a == "-f" && i+1 < len(args) {
			fieldSpec = args[i+1]
			i++
		} else if strings.HasPrefix(a, "-f") && len(a) > 2 {
			fieldSpec = a[2:]
		}
	}
	ranges := parseCutRanges(fieldSpec)
	var out []string
	for _, ln := range strings.Split(strings.TrimSuffix(input, "\n"), "\n") {
		parts := strings.Split(ln, delim)
		var selected []string
		for _, rg := range ranges {
			to := rg.to
			if to == 0 || to > len(parts) {
				to = len(parts)
			}
			for idx := rg.from; idx <= to; idx++ {
				if idx >= 1 {
					selected = append(selected, parts[idx-1])
				}
			}
		}
		out = append(out, strings.Join(selected, delim))
	}
	return strings.Join(out, "\n") + "\n"
}

func decodeTrSet(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'v':
				b.WriteByte('\v')
			case 'f':
				b.WriteByte('\f')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func applyTr(input string, args []string) string {
	del := hasFlag(args, "d")
	nonflags := nonFlagArgs(args[1:])
	if len(nonflags) >= 1 && del {
		from := []rune(expandTrRange(decodeTrSet(nonflags[0])))
		return strings.Map(func(r rune) rune {
			for _, fr := range from {
				if fr == r {
					return -1
				}
			}
			return r
		}, input)
	}
	if len(nonflags) >= 2 {
		from := []rune(expandTrRange(decodeTrSet(nonflags[0])))
		to := []rune(expandTrRange(decodeTrSet(nonflags[1])))
		if len(to) == 0 {
			return input
		}
		return strings.Map(func(r rune) rune {
			for i, fr := range from {
				if fr == r {
					return to[min(i, len(to)-1)]
				}
			}
			return r
		}, input)
	}
	return input
}

func expandTrRange(s string) string {
	var out []rune
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		if i+2 < len(rs) && rs[i+1] == '-' {
			for r := rs[i]; r <= rs[i+2]; r++ {
				out = append(out, r)
			}
			i += 2
		} else {
			out = append(out, rs[i])
		}
	}
	return string(out)
}

func applySort(input string, args []string) string {
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	if hasFlag(args, "r") {
		sort.Sort(sort.Reverse(sort.StringSlice(lines)))
	} else {
		sort.Strings(lines)
	}
	return strings.Join(lines, "\n") + "\n"
}

func applyUniq(input string, args []string) string {
	count := hasFlag(args, "c")
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	var out []string
	var prev string
	n := 0
	flush := func() {
		if n == 0 {
			return
		}
		if count {
			out = append(out, fmt.Sprintf("%7d %s", n, prev))
		} else {
			out = append(out, prev)
		}
	}
	for _, ln := range lines {
		if ln == prev {
			n++
			continue
		}
		flush()
		prev = ln
		n = 1
	}
	flush()
	return strings.Join(out, "\n") + "\n"
}

func applyWc(input string, args []string) string {
	lines := strings.Count(input, "\n")
	if input != "" && !strings.HasSuffix(input, "\n") {
		lines++
	}
	words := len(strings.Fields(input))
	bytesN := len(input)
	switch {
	case hasFlag(args, "l"):
		return fmt.Sprintf("%d\n", lines)
	case hasFlag(args, "w"):
		return fmt.Sprintf("%d\n", words)
	case hasFlag(args, "c"):
		return fmt.Sprintf("%d\n", bytesN)
	default:
		return fmt.Sprintf("%7d %7d %7d\n", lines, words, bytesN)
	}
}

func applyBase64(input string, args []string) string {
	dec := hasFlag(args, "d") || strings.Contains(strings.Join(args, " "), "--decode")
	if !dec {
		return base64.StdEncoding.EncodeToString([]byte(input))
	}
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, input)
	if clean == "" {
		return ""
	}
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return string(b)
	}
	if b, err := base64.RawStdEncoding.DecodeString(clean); err == nil {
		return string(b)
	}
	return ""
}

func applySed(input string, args []string) string {
	script := ""
	silent := hasFlag(args, "n")
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if script == "" {
			script = a
		}
	}
	if script == "" {
		return input
	}
	// s<delim>pat<delim>rep<delim>flags
	if strings.HasPrefix(script, "s") && len(script) >= 4 {
		d := script[1]
		parts := strings.Split(script[2:], string(d))
		if len(parts) >= 2 {
			re, err := regexp.Compile(parts[0])
			if err != nil {
				return input
			}
			rep := strings.ReplaceAll(parts[1], `\1`, "$1")
			global := len(parts) >= 3 && strings.Contains(parts[2], "g")
			if global {
				return re.ReplaceAllString(input, rep)
			}
			lines := strings.Split(input, "\n")
			for i, ln := range lines {
				loc := re.FindStringIndex(ln)
				if loc != nil {
					lines[i] = ln[:loc[0]] + re.ReplaceAllString(ln[loc[0]:loc[1]], rep) + ln[loc[1]:]
				}
			}
			return strings.Join(lines, "\n")
		}
	}
	if strings.HasSuffix(script, "p") && silent {
		if n, err := strconv.Atoi(strings.TrimSuffix(script, "p")); err == nil {
			lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
			if n >= 1 && n <= len(lines) {
				return lines[n-1] + "\n"
			}
		}
	}
	return input
}

func toolPath(name string) string {
	switch name {
	case "sh", "bash", "dash", "zsh":
		return "/bin/" + name
	case "cat", "ls", "chmod", "chown", "rm", "mv", "cp", "mkdir", "touch", "uname",
		"hostname", "grep", "egrep", "awk", "sed", "base64", "ssh", "scp", "ssh-keygen", "curl",
		"wget", "python", "python3", "perl", "php", "gcc", "cc", "nc", "tftp", "busybox",
		"nproc", "ping", "systemctl", "crontab", "kubectl", "nvidia-smi", "sudo",
		"nohup", "setsid", "timeout", "nice", "chattr", "lsattr", "openssl", "tar", "gzip",
		"xz", "find", "kill", "pkill", "killall", "netstat", "ss", "ifconfig", "ip", "ps",
		"top", "free", "df", "w", "who", "last", "lscpu", "lspci", "dmidecode", "mount",
		"lsblk", "iptables", "passwd", "useradd", "usermod", "chsh", "telnet",
		"apt", "apt-get", "dpkg", "stat", "true", "false", "echo", "printf", "test",
		"sort", "head", "tail", "wc", "date", "cut", "tr", "uniq", "which", "readlink",
		"dirname", "basename", "seq", "tee", "xargs", "dd", "od", "strings", "file",
		"sha256sum", "md5sum", "env", "id", "groups", "pwd", "sleep", "ln", "rmdir":
		return "/usr/bin/" + name
	}
	return ""
}
