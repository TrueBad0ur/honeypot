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
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/shell"
	"ssh-honeypot/internal/store"
)

const (
	idleTimeout  = 2 * time.Minute
	maxTimeout   = 30 * time.Minute
	maxAuthTries = 6
)

type Server struct {
	cfg   config.Config
	store *store.Store
	log   *servicelog.Log
	ssh   *ssh.Server
	wg    sync.WaitGroup
}

func New(cfg config.Config, st *store.Store, svcLog *servicelog.Log) (*Server, error) {
	signer, err := loadOrCreateHostKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	srv := &Server{cfg: cfg, store: st, log: svcLog}
	srv.ssh = &ssh.Server{
		Addr:                       net.JoinHostPort(cfg.Host.String(), strconv.Itoa(int(cfg.Port))),
		Version:                    cfg.Fingerprint,
		PasswordHandler:            srv.passwordHandler,
		PublicKeyHandler:           srv.publicKeyHandler,
		KeyboardInteractiveHandler: srv.keyboardInteractiveHandler,
		Handler:                    srv.handleSession,
		IdleTimeout:                idleTimeout,
		MaxTimeout:                 maxTimeout,
		ServerConfigCallback: func(_ ssh.Context) *gossh.ServerConfig {
			return &gossh.ServerConfig{MaxAuthTries: maxAuthTries}
		},
	}
	srv.ssh.AddHostKey(signer)
	return srv, nil
}

func (s *Server) Addr() string { return s.ssh.Addr }

func (s *Server) ListenAndServe() error { return s.ssh.ListenAndServe() }

// Close stops the listener, closes active connections and waits for handlers to finish.
func (s *Server) Close() error {
	err := s.ssh.Close()
	s.wg.Wait()
	return err
}

func (s *Server) handleSession(sess ssh.Session) {
	s.wg.Add(1)
	defer s.wg.Done()
	defer sess.Close()

	ctx := sess.Context()
	sid := ctx.SessionID()
	persona := shell.PersonaForSession(sid)
	ip, port := remoteHostPort(sess.RemoteAddr())
	if err := s.store.EnsureSession(store.Session{
		SessionID:      sid,
		RemoteIP:       ip,
		RemotePort:     port,
		Username:       sess.User(),
		ClientVersion:  ctx.ClientVersion(),
		Persona:        persona.Name,
		StartTimestamp: time.Now().Unix(),
	}); err != nil {
		log.Println("ensure session:", err)
	}
	defer func() {
		if err := s.store.FinishSession(sid, time.Now().Unix()); err != nil {
			log.Println("finish session:", err)
		}
	}()

	if s.cfg.Mode == config.ModeWarn {
		_, _ = sess.Write([]byte(s.cfg.WarnMessage + "\n"))
		_ = sess.Exit(0)
		return
	}
	s.fakeTerminal(sess, persona)
	_ = sess.Exit(0)
}

func (s *Server) ensureSession(ctx ssh.Context, authMethod string) (string, string) {
	sid := ctx.SessionID()
	ip, port := remoteHostPort(ctx.RemoteAddr())
	if err := s.store.EnsureSession(store.Session{
		SessionID:      sid,
		RemoteIP:       ip,
		RemotePort:     port,
		Username:       ctx.User(),
		AuthMethod:     authMethod,
		ClientVersion:  ctx.ClientVersion(),
		Persona:        shell.PersonaForSession(sid).Name,
		StartTimestamp: time.Now().Unix(),
	}); err != nil {
		log.Println("ensure session:", err)
	}
	return sid, ip
}

func (s *Server) logAuthEvent(ctx ssh.Context, method, body, pubKey string) {
	if s.log == nil {
		return
	}
	ip, port := remoteHostPort(ctx.RemoteAddr())
	ev := servicelog.Event{
		Time:       time.Now().Unix(),
		Service:    "ssh",
		RemoteIP:   ip,
		RemotePort: port,
		Protocol:   "ssh",
		Method:     method,
		Path:       ctx.User(),
		Status:     200,
		Body:       body,
		Extra: map[string]string{
			"session_id":     ctx.SessionID(),
			"client_version": ctx.ClientVersion(),
			"auth_method":    method,
		},
	}
	if pubKey != "" {
		ev.Headers = map[string]string{"public_key": pubKey}
	}
	ev.Artifacts = loot.Extract(body + " " + ctx.User())
	if err := s.log.Write(ev); err != nil {
		log.Println("service log:", err)
	}
}

func (s *Server) passwordHandler(ctx ssh.Context, password string) bool {
	sid, ip := s.ensureSession(ctx, "password")
	err := s.store.LogLogin(store.Login{
		SessionID:     sid,
		Username:      ctx.User(),
		Password:      password,
		RemoteIP:      ip,
		RemoteVersion: ctx.ClientVersion(),
		AuthMethod:    "password",
		Timestamp:     time.Now().Unix(),
	})
	if err != nil {
		log.Println("log login:", err)
	}
	s.logAuthEvent(ctx, "password", password, "")
	return true
}

func (s *Server) publicKeyHandler(ctx ssh.Context, key ssh.PublicKey) bool {
	sid, ip := s.ensureSession(ctx, "publickey")
	pub := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key)))
	err := s.store.LogLogin(store.Login{
		SessionID:            sid,
		Username:             ctx.User(),
		RemoteIP:             ip,
		RemoteVersion:        ctx.ClientVersion(),
		AuthMethod:           "publickey",
		PublicKey:            pub,
		PublicKeyFingerprint: gossh.FingerprintSHA256(key),
		Timestamp:            time.Now().Unix(),
	})
	if err != nil {
		log.Println("log login:", err)
	}
	s.logAuthEvent(ctx, "publickey", gossh.FingerprintSHA256(key), pub)
	return true
}

func (s *Server) keyboardInteractiveHandler(ctx ssh.Context, challenger gossh.KeyboardInteractiveChallenge) bool {
	answers, _ := challenger(ctx.User(), "", []string{"Password: "}, []bool{false})
	sid, ip := s.ensureSession(ctx, "keyboard-interactive")
	err := s.store.LogLogin(store.Login{
		SessionID:     sid,
		Username:      ctx.User(),
		Password:      strings.Join(answers, "\n"),
		RemoteIP:      ip,
		RemoteVersion: ctx.ClientVersion(),
		AuthMethod:    "keyboard-interactive",
		Timestamp:     time.Now().Unix(),
	})
	if err != nil {
		log.Println("log login:", err)
	}
	s.logAuthEvent(ctx, "keyboard-interactive", strings.Join(answers, "\n"), "")
	return true
}

func (s *Server) logCommand(sess ssh.Session, command, response string) {
	if !s.cfg.LogCommands {
		return
	}
	sid := sess.Context().SessionID()
	ts := time.Now().Unix()
	err := s.store.LogCommand(store.Command{
		SessionID: sid,
		Username:  sess.User(),
		RemoteIP:  remoteIP(sess.RemoteAddr()),
		Command:   command,
		Response:  response,
		Timestamp: ts,
	})
	if err != nil {
		log.Println("log command:", err)
	}
	if s.log != nil {
		ip, port := remoteHostPort(sess.RemoteAddr())
		if err := s.log.Write(servicelog.Event{
			Time:       ts,
			Service:    "ssh",
			RemoteIP:   ip,
			RemotePort: port,
			Protocol:   "ssh",
			Method:     "command",
			Path:       command,
			Status:     200,
			Body:       command,
			Response:   response,
			Artifacts:  loot.Extract(command),
			Extra: map[string]string{
				"username":   sess.User(),
				"session_id": sid,
			},
		}); err != nil {
			log.Println("service log:", err)
		}
	}
}

func (s *Server) logArtifacts(sess ssh.Session, command string) {
	extracted := loot.Extract(command)
	if len(extracted) == 0 {
		return
	}
	arts := make([]store.Artifact, len(extracted))
	for i, a := range extracted {
		arts[i] = store.Artifact{Type: a.Type, Value: a.Value, Context: a.Context}
	}
	err := s.store.LogArtifacts(
		sess.Context().SessionID(),
		remoteIP(sess.RemoteAddr()),
		time.Now().Unix(),
		arts,
	)
	if err != nil {
		log.Println("log artifacts:", err)
	}
}

func (s *Server) fakeTerminal(sess ssh.Session, persona shell.Persona) {
	if raw := sess.RawCommand(); raw != "" {
		output := shell.EmulateCommand(raw, sess.User(), s.cfg.Hostname, persona)
		if output != "" {
			_, _ = sess.Write([]byte(output))
		}
		s.logCommand(sess, raw, output)
		s.logArtifacts(sess, raw)
		return
	}

	user := sess.User()
	term := term.NewTerminal(sess, fmt.Sprintf("%s@%s:~$ ", user, s.cfg.Hostname))
	for {
		line, err := term.ReadLine()
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "exit" {
			s.logCommand(sess, line, "")
			return
		}
		output := shell.EmulateCommand(line, user, s.cfg.Hostname, persona)
		if output != "" {
			_, _ = term.Write([]byte(output))
		}
		s.logCommand(sess, line, output)
		s.logArtifacts(sess, line)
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
