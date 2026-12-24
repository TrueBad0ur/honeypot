package services

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssh-honeypot/internal/config"
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/tlsutil"
)

type Manager struct {
	servers    []*http.Server
	tlsConfigs []*tls.Config
	tcp        []*tcpService
	addrs      []string
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	started    bool
}

type spec struct {
	name    string
	port    uint
	handler http.Handler
	tls     bool
}

type tcpSpec struct {
	name    string
	port    uint
	handler func(net.Conn)
}

type tcpService struct {
	addr    string
	ln      net.Listener
	handler func(net.Conn)
}

func New(cfg config.Config, log *servicelog.Log) (*Manager, error) {
	specs := []spec{
		{name: "ollama", port: cfg.OllamaPort, handler: OllamaHandler(log)},
		{name: "docker", port: cfg.DockerPort, handler: DockerHandler(log)},
		{name: "jenkins", port: cfg.JenkinsPort, handler: JenkinsHandler(log)},
		{name: "kubernetes-api", port: cfg.KubeAPIPort, handler: KubernetesAPIHandler(log), tls: true},
		{name: "kubernetes-kubelet", port: cfg.KubeletPort, handler: KubeletHandler(log), tls: true},
		{name: "kubernetes-kubelet-ro", port: cfg.KubeletROPort, handler: KubeletROHandler(log)},
		{name: "etcd", port: cfg.EtcdPort, handler: EtcdHandler(log)},
		{name: "comfyui", port: cfg.ComfyUIPort, handler: ComfyUIHandler(log)},
		{name: "jupyter", port: cfg.JupyterPort, handler: JupyterHandler(log)},
		{name: "litellm", port: cfg.LiteLLMPort, handler: LiteLLMHandler(log)},
		{name: "astra", port: cfg.AstraPort, handler: AstraHandler(log)},
		{name: "game", port: cfg.GamePort, handler: GameHandler(log)},
	}
	tcpSpecs := []tcpSpec{
		{name: "telnet", port: cfg.TelnetPort, handler: TelnetHandler(log)},
		{name: "rdp", port: cfg.RDPPort, handler: RDPHandler(log, cfg.CertDir)},
		{name: "memcached", port: cfg.MemcachedPort, handler: MemcachedHandler(log)},
	}

	m := &Manager{conns: map[net.Conn]struct{}{}}
	var kubeCert tls.Certificate
	haveKubeCert := false
	for _, sp := range specs {
		if sp.port == 0 {
			continue
		}
		var cert tls.Certificate
		hasCert := false
		if sp.tls {
			if !haveKubeCert {
				loaded, err := tlsutil.LoadOrCreate(cfg.CertDir, "kubernetes")
				if err != nil {
					return nil, fmt.Errorf("kubernetes TLS cert: %w", err)
				}
				kubeCert = loaded
				haveKubeCert = true
			}
			cert = kubeCert
			hasCert = true
		}
		addr := net.JoinHostPort(cfg.Host.String(), strconv.Itoa(int(sp.port)))
		svcName := sp.name
		if strings.HasPrefix(svcName, "kubernetes-") {
			svcName = "kubernetes"
		}
		protocol := "http"
		if sp.tls {
			protocol = "https"
		}
		handler := withConnTracking(withCanary(log, svcName, protocol, withHTTPProbes(log, svcName, protocol, sp.handler)))
		srv := &http.Server{
			Addr:              addr,
			Handler:           handler,
			ConnContext:       ConnContext,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		m.servers = append(m.servers, srv)
		m.addrs = append(m.addrs, addr+" ("+sp.name+")")
		if hasCert {
			tlsCfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			}
			if log != nil {
				svcName := "kubernetes"
				tlsCfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					extra := tlsHelloExtra(chi)
					ip := ""
					if chi.Conn != nil && chi.Conn.RemoteAddr() != nil {
						ip = splitAddr(chi.Conn.RemoteAddr().String())
					}
					ev := servicelog.Event{
						Time:     time.Now().Unix(),
						Service:  svcName,
						RemoteIP: ip,
						Protocol: "https",
						Method:   "TLS",
						Path:     "handshake",
						Extra:    extra,
					}
					_ = log.Write(ev)
					return nil, nil
				}
			}
			m.tlsConfigs = append(m.tlsConfigs, tlsCfg)
		} else {
			m.tlsConfigs = append(m.tlsConfigs, nil)
		}
	}
	for _, sp := range tcpSpecs {
		if sp.port == 0 {
			continue
		}
		addr := net.JoinHostPort(cfg.Host.String(), strconv.Itoa(int(sp.port)))
		m.tcp = append(m.tcp, &tcpService{addr: addr, handler: sp.handler})
		m.addrs = append(m.addrs, addr+" ("+sp.name+")")
	}

	return m, nil
}

func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return nil
	}
	for i, srv := range m.servers {
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			for j := 0; j < i; j++ {
				_ = m.servers[j].Shutdown(context.Background())
			}
			return fmt.Errorf("listen %s: %w", srv.Addr, err)
		}
		if tlsCfg := m.tlsConfigs[i]; tlsCfg != nil {
			ln = tls.NewListener(ln, tlsCfg)
		}
		log.Printf("Started service %s", m.addrs[i])
		go func(s *http.Server, l net.Listener) {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("service %s error: %v", s.Addr, err)
			}
		}(srv, ln)
	}
	for _, ts := range m.tcp {
		ln, err := net.Listen("tcp", ts.addr)
		if err != nil {
			for _, prev := range m.tcp {
				if prev.ln != nil {
					_ = prev.ln.Close()
				}
			}
			for _, srv := range m.servers {
				_ = srv.Shutdown(context.Background())
			}
			return fmt.Errorf("listen %s: %w", ts.addr, err)
		}
		ts.ln = ln
		log.Printf("Started service %s", ts.addr)
		go m.acceptLoop(ts)
	}
	m.started = true
	return nil
}

func (m *Manager) acceptLoop(ts *tcpService) {
	for {
		conn, err := ts.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		m.mu.Lock()
		m.conns[conn] = struct{}{}
		m.mu.Unlock()
		go func(c net.Conn) {
			defer func() {
				m.mu.Lock()
				delete(m.conns, c)
				m.mu.Unlock()
				_ = c.Close()
			}()
			ts.handler(c)
		}(conn)
	}
}

func (m *Manager) Shutdown(ctx context.Context) error {
	var first error
	for _, srv := range m.servers {
		if err := srv.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	m.mu.Lock()
	for _, ts := range m.tcp {
		if ts.ln != nil {
			_ = ts.ln.Close()
		}
	}
	for conn := range m.conns {
		_ = conn.Close()
	}
	m.mu.Unlock()
	return first
}
