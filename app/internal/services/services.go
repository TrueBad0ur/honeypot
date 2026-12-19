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
	"sync"
	"time"

	"ssh-honeypot/internal/config"
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/tlsutil"
)

type Manager struct {
	servers []*http.Server
	addrs   []string
	certs   []*tls.Certificate
	mu      sync.Mutex
	started bool
}

type spec struct {
	name    string
	port    uint
	handler http.Handler
	tls     bool
}

func New(cfg config.Config, log *servicelog.Log) (*Manager, error) {
	specs := []spec{
		{name: "ollama", port: cfg.OllamaPort, handler: OllamaHandler(log)},
		{name: "docker", port: cfg.DockerPort, handler: DockerHandler(log)},
		{name: "jenkins", port: cfg.JenkinsPort, handler: JenkinsHandler(log)},
		{name: "kubernetes-api", port: cfg.KubeAPIPort, handler: KubernetesAPIHandler(log), tls: true},
		{name: "kubernetes-kubelet", port: cfg.KubeletPort, handler: KubeletHandler(log), tls: true},
	}

	m := &Manager{}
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
		echo := sp.name
		srv := &http.Server{
			Addr:              addr,
			Handler:           sp.handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		m.servers = append(m.servers, srv)
		m.addrs = append(m.addrs, addr+" ("+echo+")")
		if hasCert {
			m.certs = append(m.certs, &cert)
		} else {
			m.certs = append(m.certs, nil)
		}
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
			// Close listeners already started.
			for j := 0; j < i; j++ {
				_ = m.servers[j].Shutdown(context.Background())
			}
			return fmt.Errorf("listen %s: %w", srv.Addr, err)
		}
		if cert := m.certs[i]; cert != nil {
			ln = tls.NewListener(ln, &tls.Config{
				Certificates: []tls.Certificate{*cert},
				MinVersion:   tls.VersionTLS12,
			})
		}
		log.Printf("Started service %s", m.addrs[i])
		go func(s *http.Server, l net.Listener) {
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("service %s error: %v", s.Addr, err)
			}
		}(srv, ln)
	}
	m.started = true
	return nil
}

func (m *Manager) Shutdown(ctx context.Context) error {
	var first error
	for _, srv := range m.servers {
		if err := srv.Shutdown(ctx); err != nil && first == nil {
			first = err
		}
	}
	return first
}
