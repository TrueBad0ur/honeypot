package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/integrii/flaggy"

	"ssh-honeypot/internal/config"
	"ssh-honeypot/internal/geoip"
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/services"
	"ssh-honeypot/internal/sshserver"
	"ssh-honeypot/internal/viewer"
)

func main() {
	cfg := config.Default()

	flaggy.UInt(&cfg.Port, "p", "port", "Local port to listen for SSH on")
	flaggy.IP(&cfg.Host, "i", "interface", "IP address for the interface to listen on")
	flaggy.String(&cfg.KeyPath, "k", "key", "Path to private key for SSH server (generated if missing)")
	flaggy.String(&cfg.Fingerprint, "f", "fingerprint", "SSH Fingerprint, excluding the SSH-2.0- prefix")
	flaggy.String(&cfg.LogsDir, "", "logs-dir", "Directory for per-service JSONL logs")
	flaggy.String(&cfg.GeoIPDir, "", "geoip-dir", "Directory with DB-IP Lite country/ASN CSV(.gz) files")
	flaggy.String(&cfg.CertDir, "", "cert-dir", "Directory for self-signed TLS certificates")
	flaggy.UInt(&cfg.OllamaPort, "", "ollama-port", "Ollama API honeypot port (0 disables)")
	flaggy.UInt(&cfg.DockerPort, "", "docker-port", "Docker API honeypot port (0 disables)")
	flaggy.UInt(&cfg.JenkinsPort, "", "jenkins-port", "Jenkins honeypot port (0 disables)")
	flaggy.UInt(&cfg.KubeAPIPort, "", "kube-api-port", "Kubernetes API honeypot port (0 disables)")
	flaggy.UInt(&cfg.KubeletPort, "", "kubelet-port", "Kubernetes kubelet HTTPS honeypot port (0 disables)")
	flaggy.UInt(&cfg.KubeletROPort, "", "kubelet-ro-port", "Kubelet read-only HTTP honeypot port (0 disables)")
	flaggy.UInt(&cfg.EtcdPort, "", "etcd-port", "etcd API honeypot port (0 disables)")
	flaggy.UInt(&cfg.ComfyUIPort, "", "comfyui-port", "ComfyUI honeypot port (0 disables)")
	flaggy.UInt(&cfg.JupyterPort, "", "jupyter-port", "Jupyter honeypot port (0 disables)")
	flaggy.UInt(&cfg.LiteLLMPort, "", "litellm-port", "LiteLLM honeypot port (0 disables)")
	flaggy.UInt(&cfg.AstraPort, "", "astra-port", "Astra model portal honeypot port (0 disables)")
	flaggy.UInt(&cfg.GamePort, "", "game-port", "Web game captcha honeypot port (0 disables)")
	flaggy.UInt(&cfg.RDPPort, "", "rdp-port", "RDP honeypot port (default 3389, 0 disables)")
	flaggy.UInt(&cfg.MemcachedPort, "", "memcached-port", "Memcached honeypot port (0 disables)")
	flaggy.UInt(&cfg.TelnetPort, "", "telnet-port", "Telnet honeypot port (0 disables)")
	flaggy.UInt(&cfg.ViewerPort, "", "viewer-port", "HTTPS log viewer port (0 disables)")
	flaggy.String(&cfg.ViewerUser, "", "viewer-user", "HTTPS log viewer basic auth user")
	flaggy.String(&cfg.ViewerPass, "", "viewer-pass", "HTTPS log viewer basic auth password (or VIEWER_PASSWORD)")

	fakeShellSubcommand := flaggy.NewSubcommand("fakeshell")
	fakeShellSubcommand.String(&cfg.Hostname, "H", "hostname", "Override hostname for fake shell (default: per-persona)")
	fakeShellSubcommand.Bool(&cfg.LogCommands, "C", "logcmd", "Log user commands within the fake shell?")
	warnSubcommand := flaggy.NewSubcommand("warn")
	warnSubcommand.String(&cfg.WarnMessage, "m", "message", "Warning message to be sent after authentication")

	flaggy.AttachSubcommand(fakeShellSubcommand, 1)
	flaggy.AttachSubcommand(warnSubcommand, 1)
	flaggy.Parse()
	switch {
	case fakeShellSubcommand.Used:
		cfg.Mode = config.ModeFakeShell
	case warnSubcommand.Used:
		cfg.Mode = config.ModeWarn
	default:
		flaggy.ShowHelpAndExit("No subcommand supplied")
	}

	log.SetPrefix("SSH - ")

	if cfg.ViewerPass == "" {
		log.Fatalln("Viewer password is required: set VIEWER_PASSWORD or --viewer-pass")
	}

	svcLog, err := servicelog.Open(cfg.LogsDir)
	if err != nil {
		log.Fatalln("Service log init failed:", err)
	}
	if geoDB, err := geoip.Load(cfg.GeoIPDir); err != nil {
		log.Println("GeoIP load failed:", err)
	} else if geoDB != nil {
		svcLog.SetGeo(geoDB)
		log.Println("Loaded GeoIP/ASN database from", cfg.GeoIPDir)
	}

	srv, err := sshserver.New(cfg, svcLog)
	if err != nil {
		log.Fatalln("SSH server init failed:", err)
	}

	mgr, err := services.New(cfg, svcLog)
	if err != nil {
		log.Fatalln("Services init failed:", err)
	}
	if err := mgr.Start(); err != nil {
		log.Fatalln("Services start failed:", err)
	}

	var viewerSrv *viewer.Server
	if cfg.ViewerPort != 0 {
		viewerSrv, err = viewer.New(viewer.Config{
			Host:     cfg.Host.String(),
			Port:     cfg.ViewerPort,
			User:     cfg.ViewerUser,
			Password: cfg.ViewerPass,
			CertDir:  cfg.CertDir,
			Log:      svcLog,
		})
		if err != nil {
			log.Fatalln("Viewer init failed:", err)
		}
		if err := viewerSrv.Start(); err != nil {
			log.Fatalln("Viewer start failed:", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go svcLog.ArchiveLoop(ctx, time.Hour)

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Println("Started Honeypot SSH server on", srv.Addr())

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			log.Println("SSH server error:", err)
		}
	case <-ctx.Done():
	}

	log.Println("Shutting down...")
	if err := srv.Close(); err != nil && !errors.Is(err, ssh.ErrServerClosed) {
		log.Println("SSH server close:", err)
	}
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			log.Println("SSH server error:", err)
		}
	case <-time.After(3 * time.Second):
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Shutdown(shutdownCtx); err != nil {
		log.Println("Services shutdown:", err)
	}
	if viewerSrv != nil {
		if err := viewerSrv.Shutdown(shutdownCtx); err != nil {
			log.Println("Viewer shutdown:", err)
		}
	}
}
