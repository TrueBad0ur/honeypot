package config

import "net"

const (
	ModeFakeShell = "fakeshell"
	ModeWarn      = "warn"
)

type Config struct {
	Host        net.IP
	Port        uint
	KeyPath     string
	Fingerprint string
	DBPath      string
	Hostname    string
	LogCommands bool
	Mode        string
	WarnMessage string
}

func Default() Config {
	return Config{
		Host:        net.ParseIP("0.0.0.0"),
		Port:        22,
		KeyPath:     "id_rsa",
		Fingerprint: "OpenSSH_8.2p1 Debian-4",
		DBPath:      "db/honeypot.db",
		Hostname:    "kali",
		WarnMessage: "Don't blindly SSH into every VM you see.",
	}
}
