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
	LogsDir     string
	GeoIPDir    string
	CertDir     string
	Hostname    string
	LogCommands bool
	Mode        string
	WarnMessage string

	OllamaPort    uint
	DockerPort    uint
	JenkinsPort   uint
	KubeAPIPort   uint
	KubeletPort   uint
	KubeletROPort uint
	EtcdPort      uint
	ComfyUIPort   uint
	JupyterPort   uint
	LiteLLMPort   uint
	AstraPort     uint
	GamePort      uint
	RDPPort       uint
	MemcachedPort uint
	TelnetPort    uint
	ViewerPort    uint
	ViewerUser    string
	ViewerPass    string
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
		LogsDir:     "logs",
		GeoIPDir:    "geoip",
		CertDir:     "keys",
		WarnMessage: "Don't blindly SSH into every VM you see.",

		OllamaPort:    11434,
		DockerPort:    2375,
		JenkinsPort:   8080,
		KubeAPIPort:   6443,
		KubeletPort:   10250,
		KubeletROPort: 10255,
		EtcdPort:      2379,
		ComfyUIPort:   8188,
		JupyterPort:   8888,
		LiteLLMPort:   4000,
		AstraPort:     7860,
		GamePort:      8000,
		RDPPort:       3389,
		MemcachedPort: 11211,
		TelnetPort:    23,
		ViewerPort:    8443,
		ViewerUser:    user,
		ViewerPass:    os.Getenv("VIEWER_PASSWORD"),
	}
}
