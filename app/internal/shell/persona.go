package shell

import "hash/fnv"

type Persona struct {
	Name           string
	Hostname       string
	IP             string
	KernelRelease  string
	KernelVersion  string
	Arch           string
	CPUs           int
	CPUModel       string
	GPUModel       string
	GPUVendor      string // "amd", "nvidia", "intel" or ""
	Virt           string
	MemTotalMB     int
	OSRelease      string
	DistroRelease  string
	UptimeSeconds  float64
	Container      string // "", "docker" or "kube"
	ServiceAccount bool
	KubeNamespace  string
}

var personas = []Persona{
	{
		Name:          "debian12-x64",
		Hostname:      "debian-prod-01",
		IP:            "10.0.0.5",
		KernelRelease: "6.1.0-21-amd64",
		KernelVersion: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)",
		Arch:          "x86_64",
		CPUs:          4,
		CPUModel:      "Intel(R) Core(TM) i5-8400 CPU @ 2.80GHz",
		GPUModel:      "NVIDIA GeForce GTX 1660 SUPER",
		GPUVendor:     "nvidia",
		Virt:          "kvm",
		MemTotalMB:    8192,
		OSRelease: `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
`,
		DistroRelease: "12.5",
		UptimeSeconds: 123456789,
	},
	{
		Name:          "ubuntu22-x64",
		Hostname:      "ubuntu-web-02",
		IP:            "10.0.0.17",
		KernelRelease: "5.15.0-91-generic",
		KernelVersion: "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023",
		Arch:          "x86_64",
		CPUs:          8,
		CPUModel:      "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
		GPUModel:      "NVIDIA GeForce RTX 3060",
		GPUVendor:     "nvidia",
		Virt:          "kvm",
		MemTotalMB:    16384,
		OSRelease: `PRETTY_NAME="Ubuntu 22.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=jammy
`,
		DistroRelease: "22.04",
		UptimeSeconds: 158112000,
	},
	{
		Name:          "alpine319-arm64",
		Hostname:      "edge-alpine-01",
		IP:            "10.0.0.31",
		KernelRelease: "6.6.7-0-virt",
		KernelVersion: "#1-Alpine SMP PREEMPT_DYNAMIC Mon Dec 11 10:21:45 UTC 2023",
		Arch:          "aarch64",
		CPUs:          2,
		CPUModel:      "Cortex-A53",
		GPUModel:      "NVIDIA GeForce GTX 1650",
		GPUVendor:     "nvidia",
		Virt:          "kvm",
		MemTotalMB:    2048,
		OSRelease: `NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.19.1
PRETTY_NAME="Alpine Linux v3.19"
HOME_URL="https://alpinelinux.org/"
BUG_REPORT_URL="https://gitlab.alpinelinux.org/alpine/aports/-/issues"
`,
		DistroRelease: "3.19.1",
		UptimeSeconds: 107500000,
	},
	{
		Name:          "centos7-x64-gpu",
		Hostname:      "gpu-centos-01",
		IP:            "10.0.1.10",
		KernelRelease: "3.10.0-1160.el7.x86_64",
		KernelVersion: "#1 SMP Mon Oct 19 16:18:59 UTC 2020",
		Arch:          "x86_64",
		CPUs:          16,
		CPUModel:      "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz",
		GPUModel:      "NVIDIA GeForce GTX 1080",
		GPUVendor:     "nvidia",
		Virt:          "kvm",
		MemTotalMB:    32768,
		OSRelease: `NAME="CentOS Linux"
VERSION="7 (Core)"
ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="7"
PRETTY_NAME="CentOS Linux 7 (Core)"
ANSI_COLOR="0;31"
CPE_NAME="cpe:/o:centos:centos:7"
HOME_URL="https://www.centos.org/"
BUG_REPORT_URL="https://bugs.centos.org/"
`,
		DistroRelease: "7",
		UptimeSeconds: 189216000,
	},
	{
		Name:          "ubuntu20-x64-gpu",
		Hostname:      "dl-node-04",
		IP:            "10.0.1.24",
		KernelRelease: "5.4.0-150-generic",
		KernelVersion: "#167-Ubuntu SMP Wed May 17 10:53:20 UTC 2023",
		Arch:          "x86_64",
		CPUs:          12,
		CPUModel:      "AMD Ryzen 9 5900X 12-Core Processor",
		GPUModel:      "NVIDIA GeForce RTX 3060",
		GPUVendor:     "nvidia",
		Virt:          "none",
		MemTotalMB:    65536,
		OSRelease: `PRETTY_NAME="Ubuntu 20.04.6 LTS"
NAME="Ubuntu"
VERSION_ID="20.04"
VERSION="20.04.6 LTS (Focal Fossa)"
VERSION_CODENAME=focal
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=focal
`,
		DistroRelease: "20.04",
		UptimeSeconds: 134500000,
	},
	{
		Name:          "debian12-docker",
		Hostname:      "app-docker-01",
		IP:            "172.17.0.4",
		KernelRelease: "6.1.0-21-amd64",
		KernelVersion: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)",
		Arch:          "x86_64",
		CPUs:          4,
		CPUModel:      "Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz",
		GPUModel:      "NVIDIA GeForce RTX 2070",
		GPUVendor:     "nvidia",
		Virt:          "docker",
		MemTotalMB:    16384,
		OSRelease: `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"
`,
		DistroRelease: "12.5",
		UptimeSeconds: 112000000,
		Container:     "docker",
	},
	{
		Name:          "ubuntu22-k8s-x64",
		Hostname:      "ip-10-244-0-12",
		IP:            "10.244.0.12",
		KernelRelease: "5.15.0-91-generic",
		KernelVersion: "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023",
		Arch:          "x86_64",
		CPUs:          4,
		CPUModel:      "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
		GPUModel:      "NVIDIA Tesla T4",
		GPUVendor:     "nvidia",
		Virt:          "docker",
		MemTotalMB:    8192,
		OSRelease: `PRETTY_NAME="Ubuntu 22.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
UBUNTU_CODENAME=jammy
`,
		DistroRelease:  "22.04",
		UptimeSeconds:  97800000,
		Container:      "kube",
		ServiceAccount: true,
		KubeNamespace:  "default",
	},
}

// PersonaForSession picks a persona deterministically from the SSH session id.
func PersonaForSession(sessionID string) Persona {
	h := fnv.New32a()
	_, _ = h.Write([]byte(sessionID))
	return personas[int(h.Sum32())%len(personas)]
}

const fakeServiceAccountToken = "eyJhbGciOiJSUzI1NiIsImtpZCI6IlNpbXVsYXRlZCJ9.eyJhdWQiOlsiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjIl0sImV4cCI6MTkwMDAwMDAwMCwiaWF0IjoxNzAwMDAwMDAwLCJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMiLCJrdWJlcm5ldGVzLmlvL3NlcnZpY2VhY2NvdW50Ijp7Im5hbWUiOiJkZWZhdWx0IiwidWlkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1In0sIm5hbWVzcGFjZSI6ImRlZmF1bHQiLCJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpkZWZhdWx0In0.SimulatedSignatureForHoneypotOnly"
