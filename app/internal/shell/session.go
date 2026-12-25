package shell

import (
	"path"
	"sort"
	"strconv"
	"strings"

	"ssh-honeypot/internal/canary"
)

const maxVirtualFile = 256 << 10

type FileDownloader interface {
	Download(remoteIP, rawURL, suggestedName, source string) (content []byte, size int64, err error)
}

// Session keeps per-connection shell state: current directory, env and an
// in-memory virtual filesystem written by attacker commands.
type Session struct {
	Username       string
	Hostname       string
	Persona        Persona
	RemoteIP       string
	Downloader     FileDownloader
	Cwd            string
	Home           string
	Env            map[string]string
	Files          map[string]string
	Dirs           map[string]bool
	Processes      map[string]int
	LastExit       int
	HistoryCleared bool
	ShellPID       int
	Positional     []string
	Functions      map[string]string
}

func NewSession(username, hostname string, p Persona) *Session {
	if username == "" {
		username = "root"
	}
	home := homeDir(username)
	if hostname == "" {
		hostname = p.Hostname
	}
	s := &Session{
		Username: username,
		Hostname: hostname,
		Persona:  p,
		Cwd:      home,
		Home:     home,
		Files:    map[string]string{},
		Dirs:     map[string]bool{},
		Processes: map[string]int{
			"Opera": 2555,
			"cnrig": 2333,
			"java":  2211,
			"xmrig": 2444,
		},
		ShellPID:  1402,
		Functions: map[string]string{},
		Env: map[string]string{
			"USER":     username,
			"LOGNAME":  username,
			"HOME":     home,
			"PWD":      home,
			"HOSTNAME": hostname,
			"SHELL":    "/bin/bash",
			"PATH":     "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"LANG":     "C.UTF-8",
		},
	}
	seedRivalMinerArtifacts(s)
	s.Dirs[path.Join(home, ".ssh")] = true
	s.Dirs[path.Join(home, ".kube")] = true
	s.Dirs["/root/.kube"] = true
	s.Dirs["/etc/kubernetes"] = true
	host := canary.PublicHost()
	kubeconfig := canary.Kubeconfig(host)
	s.Files[path.Join(home, ".kube", "config")] = kubeconfig
	s.Files["/root/.kube/config"] = kubeconfig
	s.Files["/etc/kubernetes/admin.conf"] = kubeconfig
	dockerConfig := canary.DockerConfig(host)
	netrc := canary.Netrc(host)
	gitCredentials := canary.GitCredentials(host)
	litellmConfig := canary.LiteLLMConfig(host)
	etcdConfig := canary.EtcdConfig(host)
	s.Dirs[path.Join(home, ".docker")] = true
	s.Dirs["/root/.docker"] = true
	s.Dirs[path.Join(home, ".config")] = true
	s.Dirs["/root/.config"] = true
	s.Dirs[path.Join(home, ".config", "litellm")] = true
	s.Dirs["/root/.config/litellm"] = true
	s.Dirs["/etc/etcd"] = true
	s.Files[path.Join(home, ".docker", "config.json")] = dockerConfig
	s.Files["/root/.docker/config.json"] = dockerConfig
	s.Files[path.Join(home, ".netrc")] = netrc
	s.Files["/root/.netrc"] = netrc
	s.Files[path.Join(home, ".git-credentials")] = gitCredentials
	s.Files["/root/.git-credentials"] = gitCredentials
	s.Files[path.Join(home, ".config", "litellm", "config.yaml")] = litellmConfig
	s.Files["/root/.config/litellm/config.yaml"] = litellmConfig
	s.Files[path.Join(home, ".etcdctl.conf")] = etcdConfig
	s.Files["/root/.etcdctl.conf"] = etcdConfig
	s.Files["/etc/etcd/etcd.conf"] = etcdConfig
	if host != "" {
		s.Env["DOCKER_HOST"] = "tcp://" + host + ":2375"
		s.Env["DOCKER_AUTH_TOKEN"] = canary.DockerToken
		s.Env["LITELLM_BASE_URL"] = "http://" + host + ":4000"
		s.Env["LITELLM_API_KEY"] = "sk-litellm-9f4c2a7e1b6d4a8f3c2e1b0d9a8f7e6c"
		s.Env["ETCDCTL_ENDPOINTS"] = "http://" + host + ":2379"
		s.Env["ETCDCTL_USER"] = "root:" + canary.EtcdToken
	}
	return s
}

func seedRivalMinerArtifacts(s *Session) {
	rivalFiles := []string{
		"/dev/shm/.x",
		"/tmp/.diicot",
		"/tmp/kuak",
		"/var/tmp/.update-logs/History",
		"/var/tmp/.update-logs/Update",
		"/var/tmp/Documents/.diicot",
		"/var/tmp/payload",
	}
	for _, p := range rivalFiles {
		s.Files[p] = fakeBinaryContent
	}
	s.Dirs["/var/tmp/.update-logs"] = true
	s.Dirs["/var/tmp/Documents"] = true
}

// Emulate runs a command line against this session state.
func (s *Session) Emulate(line string) string {
	if out, ok := s.simulateShellBehaviorProbe(line); ok {
		return out
	}
	if out, ok := s.simulateUtilityProbe(line); ok {
		return out
	}
	return s.emulateDepth(line, 0)
}

// PromptPath returns cwd collapsed with ~ for the shell prompt.
func (s *Session) PromptPath() string {
	if s.Cwd == s.Home {
		return "~"
	}
	if strings.HasPrefix(s.Cwd, s.Home+"/") {
		return "~" + strings.TrimPrefix(s.Cwd, s.Home)
	}
	return s.Cwd
}

// ResolvePath expands ~, $HOME and relative paths against cwd.
func (s *Session) ResolvePath(p string) string {
	p = strings.TrimSpace(p)
	p = s.expandVars(p)
	if p == "" {
		return s.Cwd
	}
	if p == "~" {
		return s.Home
	}
	if strings.HasPrefix(p, "~/") {
		return path.Clean(s.Home + "/" + strings.TrimPrefix(p, "~/"))
	}
	if !strings.HasPrefix(p, "/") {
		return path.Clean(path.Join(s.Cwd, p))
	}
	return path.Clean(p)
}

func (s *Session) WriteFile(p, content string, appendData bool) {
	abs := s.ResolvePath(p)
	if abs == "/dev/null" {
		return
	}
	if appendData {
		content = s.Files[abs] + content
	}
	if len(content) > maxVirtualFile {
		content = content[:maxVirtualFile]
	}
	s.Files[abs] = content
}

func (s *Session) ReadFile(p string) (string, bool) {
	v, ok := s.Files[s.ResolvePath(p)]
	return v, ok
}

// CustomDirEntries lists virtual files/dirs directly under dir.
func (s *Session) CustomDirEntries(dir string) []string {
	names := map[string]bool{}
	dir = path.Clean(dir)
	for f := range s.Files {
		if path.Dir(f) == dir {
			names[path.Base(f)] = true
		}
	}
	for d := range s.Dirs {
		if path.Dir(d) == dir {
			names[path.Base(d)] = true
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s *Session) expandVars(input string) string {
	var b strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == '\\' && !inSingle && i+1 < len(input) {
			b.WriteByte(c)
			i++
			b.WriteByte(input[i])
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if c == '~' && !inSingle && !inDouble && (i == 0 || isTildeBoundary(input[i-1])) {
			j := i + 1
			for j < len(input) && (input[j] == '_' || input[j] == '-' || input[j] >= 'a' && input[j] <= 'z' || input[j] >= 'A' && input[j] <= 'Z' || input[j] >= '0' && input[j] <= '9') {
				j++
			}
			user := input[i+1 : j]
			home := ""
			if user == "" || user == s.Username {
				home = s.Home
			} else if user == "root" {
				home = "/root"
			}
			if home != "" && (j == len(input) || input[j] == '/' || isTildeBoundary(input[j])) {
				b.WriteString(home)
				i = j - 1
				continue
			}
		}
		if c == '$' && !inSingle {
			if i+1 < len(input) && input[i+1] == '?' {
				b.WriteString(itoa(s.LastExit))
				i++
				continue
			}
			if i+1 < len(input) && input[i+1] == '$' {
				b.WriteString(itoa(s.ShellPID))
				i++
				continue
			}
			if i+1 < len(input) && input[i+1] == '#' {
				b.WriteString(itoa(len(s.Positional)))
				i++
				continue
			}
			if i+1 < len(input) && (input[i+1] == '@' || input[i+1] == '*') {
				b.WriteString(strings.Join(s.Positional, " "))
				i++
				continue
			}
			if i+2 < len(input) && input[i+1] == '(' && input[i+2] == '(' {
				if end, ok := findArithmeticEnd(input, i+3); ok {
					if val, ok := evalShellArithmetic(input[i+3 : end]); ok {
						b.WriteString(strconv.FormatInt(val, 10))
						i = end + 1
						continue
					}
				}
			}
			if i+1 < len(input) && input[i+1] >= '0' && input[i+1] <= '9' {
				idx := int(input[i+1] - '0')
				if idx > 0 && idx <= len(s.Positional) {
					b.WriteString(s.Positional[idx-1])
				}
				i++
				continue
			}
			name := ""
			positional := -1
			if i+1 < len(input) && input[i+1] == '{' {
				end := strings.IndexByte(input[i+2:], '}')
				if end >= 0 {
					name = input[i+2 : i+2+end]
					i = i + 2 + end
				}
			} else {
				j := i + 1
				for j < len(input) && (input[j] == '_' || input[j] >= 'a' && input[j] <= 'z' || input[j] >= 'A' && input[j] <= 'Z' || input[j] >= '0' && input[j] <= '9') {
					j++
				}
				if j > i+1 {
					name = input[i+1 : j]
					i = j - 1
				}
			}
			if name != "" {
				if idx, err := strconv.Atoi(name); err == nil {
					positional = idx
				}
				if positional > 0 {
					if positional <= len(s.Positional) {
						b.WriteString(s.Positional[positional-1])
					}
					continue
				}
				if name == "#" {
					b.WriteString(itoa(len(s.Positional)))
					continue
				}
				if name == "@" || name == "*" {
					b.WriteString(strings.Join(s.Positional, " "))
					continue
				}
				b.WriteString(s.Env[name])
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isTildeBoundary(c byte) bool {
	switch c {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '=', '"', '\'':
		return true
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func personaIP(p Persona) string {
	if p.IP != "" {
		return p.IP
	}
	return "10.0.0.5"
}

func sortedEnvKeys(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func envOutput(s *Session) string {
	var b strings.Builder
	for _, k := range sortedEnvKeys(s.Env) {
		b.WriteString(k + "=" + s.Env[k] + "\n")
	}
	return b.String()
}

// shellTest evaluates the common bot idioms [ -f file ], [ -d dir ], [ -e path ], !.
func shellTest(args []string, s *Session) bool {
	if len(args) == 0 {
		return false
	}
	negate := false
	if args[0] == "!" {
		negate = true
		args = args[1:]
	}
	res := false
	if len(args) == 0 {
		res = false
	} else if len(args) == 1 {
		res = args[0] != ""
	} else {
		target := args[len(args)-1]
		abs := s.ResolvePath(target)
		switch args[0] {
		case "-f":
			_, res = s.Files[abs]
			if !res {
				_, res = catFile(abs, s)
			}
		case "-d":
			res = s.Dirs[abs] || abs == "/" || abs == "/tmp" || abs == "/etc" || abs == "/root" || abs == s.Home || abs == "/usr/bin"
		case "-e", "-r", "-x", "-s", "-L", "-h":
			_, isFile := s.Files[abs]
			res = isFile || s.Dirs[abs] || abs == "/" || abs == "/tmp" || abs == "/etc" || abs == "/root" || abs == s.Home
			if !res {
				_, res = catFile(abs, s)
			}
		case "-z":
			res = target == ""
		case "-n":
			res = target != ""
		default:
			res = false
		}
	}
	if negate {
		return !res
	}
	return res
}

type logicalPart struct {
	op  string // preceding operator: "", ";", "&&", "||"
	cmd string
}

// splitLogical splits a shell line by ";", "&&" and "||" outside quotes while
// preserving the operator that precedes each part.
func splitLogical(s string) []logicalPart {
	var result []logicalPart
	var current strings.Builder
	op := ""
	emit := func(nextOp string) {
		result = append(result, logicalPart{op: op, cmd: current.String()})
		current.Reset()
		op = nextOp
	}
	inSingle, inDouble := false, false
	parenDepth := 0
	braceDepth := 0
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
		case '{':
			if !inSingle && !inDouble {
				braceDepth++
			}
			current.WriteByte(c)
		case '}':
			if !inSingle && !inDouble && braceDepth > 0 {
				braceDepth--
			}
			current.WriteByte(c)
		case ';':
			if !inSingle && !inDouble && parenDepth == 0 && braceDepth == 0 {
				emit(";")
			} else {
				current.WriteByte(c)
			}
		case '&':
			if !inSingle && !inDouble && parenDepth == 0 && braceDepth == 0 && i+1 < len(s) && s[i+1] == '&' {
				i++
				emit("&&")
			} else {
				current.WriteByte(c)
			}
		case '|':
			if !inSingle && !inDouble && parenDepth == 0 && braceDepth == 0 && i+1 < len(s) && s[i+1] == '|' {
				i++
				emit("||")
			} else {
				current.WriteByte(c)
			}
		default:
			current.WriteByte(c)
		}
	}
	emit(";")
	return result
}
