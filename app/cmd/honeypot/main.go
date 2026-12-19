package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/gliderlabs/ssh"
	"github.com/integrii/flaggy"

	"ssh-honeypot/internal/config"
	"ssh-honeypot/internal/sshserver"
	"ssh-honeypot/internal/store"
)

func main() {
	cfg := config.Default()

	flaggy.UInt(&cfg.Port, "p", "port", "Local port to listen for SSH on")
	flaggy.IP(&cfg.Host, "i", "interface", "IP address for the interface to listen on")
	flaggy.String(&cfg.KeyPath, "k", "key", "Path to private key for SSH server (generated if missing)")
	flaggy.String(&cfg.Fingerprint, "f", "fingerprint", "SSH Fingerprint, excluding the SSH-2.0- prefix")
	flaggy.String(&cfg.DBPath, "d", "db", "Path to SQLite database")

	fakeShellSubcommand := flaggy.NewSubcommand("fakeshell")
	fakeShellSubcommand.String(&cfg.Hostname, "H", "hostname", "Hostname for fake shell prompt")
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

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalln("Database connection failed:", err)
	}
	defer st.Close()

	srv, err := sshserver.New(cfg, st)
	if err != nil {
		log.Fatalln("Server init failed:", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go st.RunMaintenance(ctx)
	log.Println("Started DB maintenance (backup every 15 MB, WAL checkpoint every 5 min)")

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	log.Println("Started Honeypot SSH server on", srv.Addr())

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			log.Println("Server error:", err)
		}
	case <-ctx.Done():
		log.Println("Shutting down...")
		if err := srv.Close(); err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			log.Println("Server close:", err)
		}
		if err := <-errCh; err != nil && !errors.Is(err, ssh.ErrServerClosed) {
			log.Println("Server error:", err)
		}
	}
}
