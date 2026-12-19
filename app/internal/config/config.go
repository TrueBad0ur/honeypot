package config

import (
	"net"
	"os"
)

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
	LogsDir     string
	CertDir     string
	Hostname    string
	LogCommands bool
	Mode        string
	WarnMessage string

	OllamaPort  uint
	DockerPort  uint
	JenkinsPort uint
	KubeAPIPort uint
	KubeletPort uint
	ViewerPort  uint
	ViewerUser  string
	ViewerPass  string
}

func Default() Config {
	user := os.Getenv("VIEWER_USER")
	if user == "" {
		user = "admin"
	}
	return Config{
		Host:        net.ParseIP("0.0.0.0"),
		Port:        22,
		KeyPath:     "id_rsa",
		Fingerprint: "OpenSSH_8.2p1 Debian-4",
		DBPath:      "db/honeypot.db",
		LogsDir:     "logs",
		CertDir:     "keys",
		Hostname:    "kali",
		WarnMessage: "Don't blindly SSH into every VM you see.",

		OllamaPort:  11434,
		DockerPort:  2375,
		JenkinsPort: 8080,
		KubeAPIPort: 6443,
		KubeletPort: 10250,
		ViewerPort:  8443,
		ViewerUser:  user,
		ViewerPass:  os.Getenv("VIEWER_PASSWORD"),
	}
}
