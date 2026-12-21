package sshserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"ssh-honeypot/internal/config"
	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/payloads"
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/shell"
)

const (
	idleTimeout  = 2 * time.Minute
	maxTimeout   = 30 * time.Minute
	maxAuthTries = 6
)

type Server struct {
	cfg           config.Config
	log           *servicelog.Log
	ssh           *ssh.Server
	wg            sync.WaitGroup
	mu            sync.Mutex
	state         map[string]*shell.Session
	auth          map[string]string
	connIDs       map[string]string
	sharedUploads map[string]map[string]string
	sharedOrder   map[string][]string
}

func New(cfg config.Config, svcLog *servicelog.Log) (*Server, error) {
	signer, err := loadOrCreateHostKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	srv := &Server{
		cfg:           cfg,
		log:           svcLog,
		state:         map[string]*shell.Session{},
		auth:          map[string]string{},
		connIDs:       map[string]string{},
		sharedUploads: map[string]map[string]string{},
		sharedOrder:   map[string][]string{},
	}
	srv.ssh = &ssh.Server{
		Addr:                       net.JoinHostPort(cfg.Host.String(), strconv.Itoa(int(cfg.Port))),
		Version:                    cfg.Fingerprint,
		PasswordHandler:            srv.passwordHandler,
		PublicKeyHandler:           srv.publicKeyHandler,
		KeyboardInteractiveHandler: srv.keyboardInteractiveHandler,
		Handler:                    srv.handleSession,
		IdleTimeout:                idleTimeout,
		MaxTimeout:                 maxTimeout,
		ConnCallback: func(ctx ssh.Context, conn net.Conn) net.Conn {
			ip, _ := remoteHostPort(conn.RemoteAddr())
			key := connKey(conn.RemoteAddr())
			connID := fmt.Sprintf("%x", time.Now().UnixNano())
			srv.mu.Lock()
			srv.connIDs[key] = connID
			srv.mu.Unlock()
			return newSniffConn(conn, svcLog, ip, connID, func() { srv.dropConnection(key) })
		},
		SessionRequestCallback: func(sess ssh.Session, requestType string) bool {
			switch requestType {
			case "exec", "shell", "subsystem":
				// Exec commands, interactive sessions and subsystems are logged
				// by their own handlers with full details.
				return true
			}
			srv.logSessionRequest(sess, requestType)
			return true
		},
		PtyCallback: func(ctx ssh.Context, pty ssh.Pty) bool {
			srv.logEvent(servicelog.Event{
				Time:     time.Now().Unix(),
				Service:  "ssh",
				RemoteIP: remoteIP(ctx.RemoteAddr()),
				Protocol: "ssh",
				ConnID:   srv.connIDFor(ctx.RemoteAddr()),
				Method:   "pty",
				Path:     pty.Term,
				Status:   200,
				Extra: map[string]string{
					"session_id": ctx.SessionID(),
					"username":   ctx.User(),
					"term":       pty.Term,
					"width":      strconv.Itoa(pty.Window.Width),
					"height":     strconv.Itoa(pty.Window.Height),
				},
			})
			return true
		},
		SubsystemHandlers: map[string]ssh.SubsystemHandler{
			"sftp":    srv.handleSFTP,
			"default": srv.handleSubsystemDefault,
		},
		ServerConfigCallback: func(_ ssh.Context) *gossh.ServerConfig {
			return &gossh.ServerConfig{MaxAuthTries: maxAuthTries}
		},
	}
	srv.ssh.AddHostKey(signer)
	return srv, nil
}

func (s *Server) Addr() string { return s.ssh.Addr }

func (s *Server) ListenAndServe() error { return s.ssh.ListenAndServe() }

// Serve serves SSH on an existing listener (used by tests).
func (s *Server) Serve(l net.Listener) error { return s.ssh.Serve(l) }

// Close stops the listener, closes active connections and waits for handlers to finish.
func (s *Server) Close() error {
	err := s.ssh.Close()
	s.wg.Wait()
	return err
}

func (s *Server) logEvent(ev servicelog.Event) {
	if s.log == nil {
		return
	}
	if err := s.log.Write(ev); err != nil {
		log.Println("service log:", err)
	}
}

func (s *Server) hostnameFor(p shell.Persona) string {
	if s.cfg.Hostname != "" {
		return s.cfg.Hostname
	}
	return p.Hostname
}

func connKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func (s *Server) setAuthMethod(ctx ssh.Context, method string) {
	key := connKey(ctx.RemoteAddr())
	s.mu.Lock()
	s.auth[key] = method
	s.mu.Unlock()
}

func (s *Server) authMethod(addr net.Addr) string {
	key := connKey(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth[key]
}

func (s *Server) connIDFor(addr net.Addr) string {
	key := connKey(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connIDs[key]
}

func (s *Server) getSessionState(sess ssh.Session) *shell.Session {
	sid := sess.Context().SessionID()
	persona := shell.PersonaForSession(sid)
	hostname := s.hostnameFor(persona)
	key := connKey(sess.RemoteAddr())
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.state[key]; ok {
		return st
	}
	st := shell.NewSession(sess.User(), hostname, persona)
	st.RemoteIP = remoteIP(sess.RemoteAddr())
	if s.log != nil {
		st.Downloader = payloads.ForDir(s.log.Dir())
	}
	s.applySharedUploadsLocked(st.RemoteIP, st)
	s.state[key] = st
	return st
}

func (s *Server) applySharedUploadsLocked(ip string, st *shell.Session) {
	for path, content := range s.sharedUploads[ip] {
		st.Files[path] = content
	}
}

func (s *Server) applySharedUploads(ip string, st *shell.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applySharedUploadsLocked(ip, st)
}

// emulateCommand refreshes uploads remembered by concurrent SCP/SFTP sessions
// before running a command, so an uploaded payload is visible to later exec
// sessions from the same attacker IP.
func (s *Server) emulateCommand(st *shell.Session, line string) string {
	if st != nil && st.RemoteIP != "" {
		s.applySharedUploads(st.RemoteIP, st)
	}
	return st.Emulate(line)
}

func (s *Server) dropConnection(key string) {
	s.mu.Lock()
	delete(s.state, key)
	delete(s.auth, key)
	delete(s.connIDs, key)
	s.mu.Unlock()
}

func (s *Server) logSessionRequest(sess ssh.Session, reqType string) {
	extra := map[string]string{
		"session_id": sess.Context().SessionID(),
		"username":   sess.User(),
	}
	if len(sess.Environ()) > 0 {
		extra["env"] = strings.Join(sess.Environ(), "\n")
	}
	s.logEvent(servicelog.Event{
		Time:     time.Now().Unix(),
		Service:  "ssh",
		RemoteIP: remoteIP(sess.RemoteAddr()),
		Protocol: "ssh",
		ConnID:   s.connIDFor(sess.RemoteAddr()),
		Method:   "request",
		Path:     reqType,
		Status:   200,
		Extra:    extra,
	})
}

func (s *Server) handleSubsystemDefault(sess ssh.Session) {
	s.logEvent(servicelog.Event{
		Time:     time.Now().Unix(),
		Service:  "ssh",
		RemoteIP: remoteIP(sess.RemoteAddr()),
		Protocol: "ssh",
		ConnID:   s.connIDFor(sess.RemoteAddr()),
		Method:   "subsystem",
		Path:     sess.Subsystem(),
		Status:   200,
		Extra: map[string]string{
			"session_id": sess.Context().SessionID(),
			"username":   sess.User(),
		},
	})
}

func (s *Server) handleSession(sess ssh.Session) {
	s.wg.Add(1)
	defer s.wg.Done()
	defer sess.Close()

	ctx := sess.Context()
	sid := ctx.SessionID()
	connID := s.connIDFor(sess.RemoteAddr())
	persona := shell.PersonaForSession(sid)
	hostname := s.hostnameFor(persona)
	ip := remoteIP(sess.RemoteAddr())
	start := time.Now()
	state := s.getSessionState(sess)
	commands := 0
	bytesIn, bytesOut := 0, 0
	execMode := sess.RawCommand() != ""

	extra := map[string]string{
		"session_id":     sid,
		"username":       sess.User(),
		"persona":        persona.Name,
		"hostname":       hostname,
		"auth_method":    s.authMethod(sess.RemoteAddr()),
		"client_version": ctx.ClientVersion(),
	}
	if persona.Container != "" {
		extra["container"] = persona.Container
	}
	if !execMode {
		s.logEvent(servicelog.Event{
			Time:     time.Now().Unix(),
			Service:  "ssh",
			RemoteIP: ip,
			Protocol: "ssh",
			ConnID:   connID,
			Method:   "session",
			Path:     "start",
			Status:   200,
			Extra:    extra,
		})
	}
	if env := sess.Environ(); len(env) > 0 {
		envExtra := map[string]string{
			"session_id": sid,
			"username":   sess.User(),
		}
		for _, kv := range env {
			if i := strings.IndexByte(kv, '='); i > 0 {
				envExtra["env."+kv[:i]] = kv[i+1:]
			}
		}
		s.logEvent(servicelog.Event{
			Time:     time.Now().Unix(),
			Service:  "ssh",
			RemoteIP: ip,
			Protocol: "ssh",
			ConnID:   connID,
			Method:   "env",
			Path:     "env",
			Status:   200,
			Body:     strings.Join(env, "\n"),
			Extra:    envExtra,
		})
	}
	defer func() {
		if execMode {
			return
		}
		endExtra := map[string]string{
			"session_id":     sid,
			"username":       sess.User(),
			"persona":        persona.Name,
			"hostname":       hostname,
			"auth_method":    s.authMethod(sess.RemoteAddr()),
			"client_version": ctx.ClientVersion(),
			"commands":       strconv.Itoa(commands),
			"bytes_in":       strconv.Itoa(bytesIn),
			"bytes_out":      strconv.Itoa(bytesOut),
		}
		s.logEvent(servicelog.Event{
			Time:       time.Now().Unix(),
			Service:    "ssh",
			RemoteIP:   ip,
			Protocol:   "ssh",
			ConnID:     connID,
			Method:     "session",
			Path:       "end",
			Status:     200,
			DurationMs: time.Since(start).Milliseconds(),
			Extra:      endExtra,
		})
	}()

	if s.cfg.Mode == config.ModeWarn {
		_, _ = sess.Write([]byte(s.cfg.WarnMessage + "\n"))
		_ = sess.Exit(0)
		return
	}
	s.fakeTerminal(sess, state, &commands, &bytesIn, &bytesOut)
	_ = sess.Exit(0)
}

func (s *Server) logAuthEvent(ctx ssh.Context, method, body, pubKey, fingerprint string) {
	ip, _ := remoteHostPort(ctx.RemoteAddr())
	extra := map[string]string{
		"session_id":     ctx.SessionID(),
		"username":       ctx.User(),
		"client_version": ctx.ClientVersion(),
		"auth_method":    method,
	}
	if pubKey != "" {
		extra["public_key"] = pubKey
	}
	if fingerprint != "" {
		extra["public_key_fingerprint"] = fingerprint
	}
	ev := servicelog.Event{
		Time:      time.Now().Unix(),
		Service:   "ssh",
		RemoteIP:  ip,
		Protocol:  "ssh",
		ConnID:    s.connIDFor(ctx.RemoteAddr()),
		Method:    method,
		Path:      ctx.User(),
		Status:    200,
		Body:      body,
		Extra:     extra,
		Artifacts: loot.Extract(body + " " + ctx.User() + " " + pubKey),
	}
	s.logEvent(ev)
}

func (s *Server) passwordHandler(ctx ssh.Context, password string) bool {
	s.setAuthMethod(ctx, "password")
	s.logAuthEvent(ctx, "password", password, "", "")
	return true
}

func (s *Server) publicKeyHandler(ctx ssh.Context, key ssh.PublicKey) bool {
	s.setAuthMethod(ctx, "publickey")
	pub := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
	fp := gossh.FingerprintSHA256(key)
	s.logAuthEvent(ctx, "publickey", fp, pub, fp)
	return true
}

func (s *Server) keyboardInteractiveHandler(ctx ssh.Context, challenger gossh.KeyboardInteractiveChallenge) bool {
	answers, _ := challenger(ctx.User(), "", []string{"Password: "}, []bool{false})
	s.setAuthMethod(ctx, "keyboard-interactive")
	s.logAuthEvent(ctx, "keyboard-interactive", strings.Join(answers, "\n"), "", "")
	return true
}

func (s *Server) logCommand(sess ssh.Session, session *shell.Session, command, response string, dur time.Duration) {
	if !s.cfg.LogCommands {
		return
	}
	sid := sess.Context().SessionID()
	ts := time.Now().Unix()
	ip := remoteIP(sess.RemoteAddr())
	extra := map[string]string{
		"username":       sess.User(),
		"session_id":     sid,
		"client_version": sess.Context().ClientVersion(),
		"auth_method":    s.authMethod(sess.RemoteAddr()),
	}
	if session != nil {
		extra["persona"] = session.Persona.Name
		extra["hostname"] = session.Hostname
		extra["cwd"] = session.Cwd
		if session.Persona.Container != "" {
			extra["container"] = session.Persona.Container
		}
	}
	if err := s.log.Write(servicelog.Event{
		Time:       ts,
		Service:    "ssh",
		RemoteIP:   ip,
		Protocol:   "ssh",
		ConnID:     s.connIDFor(sess.RemoteAddr()),
		Method:     "command",
		Path:       command,
		Status:     200,
		DurationMs: dur.Milliseconds(),
		Body:       command,
		Response:   response,
		Artifacts:  loot.Extract(command),
		Extra:      extra,
	}); err != nil {
		log.Println("service log:", err)
	}
}

func (s *Server) fakeTerminal(sess ssh.Session, state *shell.Session, commands, bytesIn, bytesOut *int) {
	if raw := sess.RawCommand(); raw != "" {
		if strings.HasPrefix(raw, "scp ") || strings.HasPrefix(raw, "/usr/bin/scp ") {
			s.logCommand(sess, state, raw, "", 0)
			*commands++
			s.handleSCP(sess, raw)
			return
		}
		t0 := time.Now()
		output := s.emulateCommand(state, raw)
		dur := time.Since(t0)
		if output != "" {
			_, _ = sess.Write([]byte(output))
		}
		*bytesIn += len(raw)
		*bytesOut += len(output)
		*commands++
		s.logCommand(sess, state, raw, output, dur)
		return
	}

	user := sess.User()
	hostname := state.Hostname
	prompt := func() string {
		return fmt.Sprintf("%s@%s:%s$ ", user, hostname, state.PromptPath())
	}
	t := term.NewTerminal(sess, prompt())
	for {
		line, err := t.ReadLine()
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == "exit" || fields[0] == "logout") {
			s.logCommand(sess, state, line, "", 0)
			*commands++
			return
		}
		t0 := time.Now()
		output := s.emulateCommand(state, line)
		dur := time.Since(t0)
		if output != "" {
			_, _ = t.Write([]byte(output))
		}
		*bytesIn += len(line)
		*bytesOut += len(output)
		*commands++
		s.logCommand(sess, state, line, output, dur)
		t.SetPrompt(prompt())
	}
}

func remoteHostPort(addr net.Addr) (string, string) {
	if addr == nil {
		return "", ""
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), ""
	}
	return host, port
}

func remoteIP(addr net.Addr) string {
	host, _ := remoteHostPort(addr)
	return host
}

func loadOrCreateHostKey(path string) (gossh.Signer, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return gossh.ParsePrivateKey(data)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read host key: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create host key dir: %w", err)
	}
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write host key: %w", err)
	}
	log.Println("Generated new host key:", path)
	return gossh.NewSignerFromKey(priv)
}
