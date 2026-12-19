package shell

import (
	"fmt"
	"strings"
)

// SplitBySemicolonOutsideQuotes splits by ";" only when not inside single or double quotes
// (e.g. sed 's/^ *//;s/ *$//' stays one segment).
func SplitBySemicolonOutsideQuotes(s string) []string {
	return splitOutsideQuotes(s, false)
}

// SplitCommandLine splits a shell line by ";", "&&", "||" and "|" outside quotes.
func SplitCommandLine(s string) []string {
	return splitOutsideQuotes(s, true)
}

func splitOutsideQuotes(s string, operators bool) []string {
	var result []string
	var current strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
			current.WriteByte(c)
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
			current.WriteByte(c)
		case '\\':
			if i+1 < len(s) {
				current.WriteByte(s[i+1])
				i++
			} else {
				current.WriteByte(c)
			}
		case ';':
			if !inSingle && !inDouble {
				result = append(result, current.String())
				current.Reset()
			} else {
				current.WriteByte(c)
			}
		case '&', '|':
			if operators && !inSingle && !inDouble {
				if i+1 < len(s) && s[i+1] == c {
					i++
				}
				result = append(result, current.String())
				current.Reset()
			} else {
				current.WriteByte(c)
			}
		default:
			current.WriteByte(c)
		}
	}
	result = append(result, current.String())
	return result
}

// EmulateCommand returns fake OS output for bot commands. Splits by newlines and
// shell operators (;, &&, ||, |) outside quotes and emulates each segment.
func EmulateCommand(line, username, hostname string, p Persona) string {
	var out strings.Builder
	lines := strings.Split(line, "\n")
	for _, ln := range lines {
		segments := SplitCommandLine(ln)
		for _, seg := range segments {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			parts := strings.Fields(seg)
			if len(parts) == 0 {
				continue
			}
			// Strip leading environment assignments (FOO=bar cmd ...).
			for len(parts) > 0 && strings.Contains(parts[0], "=") && !strings.HasPrefix(parts[0], "=") {
				seg = strings.TrimSpace(strings.TrimPrefix(seg, parts[0]))
				parts = strings.Fields(seg)
			}
			if len(parts) == 0 {
				continue
			}
			cmd := parts[0]
			if cmd == "for" || cmd == "do" || cmd == "done" || cmd == "if" || cmd == "then" || cmd == "fi" || cmd == "else" || cmd == "break" || cmd == "export" {
				continue
			}
			if cmd == "busybox" && len(parts) > 1 {
				seg = strings.TrimSpace(strings.TrimPrefix(seg, cmd))
				parts = strings.Fields(seg)
				if len(parts) == 0 {
					continue
				}
				cmd = parts[0]
			}
			rest := strings.TrimSpace(strings.TrimPrefix(seg, cmd))
			rawCmd := cmd
			if !strings.HasPrefix(cmd, ".") {
				if i := strings.LastIndex(cmd, "/"); i >= 0 {
					cmd = cmd[i+1:]
				}
			}

			switch cmd {
			case "exit", "cd", "chmod", "chown", "rm", "history", "sleep", "mv", "cp",
				"mkdir", "rmdir", "touch", "export", "unset", "ulimit", "sync", "clear",
				"kill", "wait", "nohup", "setsid", "scp", "tftp", "base64":
				continue
			case "ls":
				switch {
				case strings.Contains(rest, "-la") && strings.Contains(seg, "/var/run"):
					out.WriteString("total 12\ndrwxr-xr-x 12 root root 300 Jan 15 12:34 .\ndrwxr-xr-x 5 root root 4096 Jan 14 10:00 ..\n-rw-r--r-- 1 root root 0 Jan 15 12:00 gcc.pid\n")
				case strings.Contains(seg, "/tmp"):
					out.WriteString("systemd-private-4f2a\n.X11-unix\n")
				case strings.Contains(rest, "-la") && strings.Contains(seg, "/ "):
					out.WriteString("total 64\ndrwxr-xr-x 5 root root 4096 Jan 15 12:00 .\nlrwxrwxrwx 1 root root 7 Jan 14 10:00 bin -> usr/bin\ndrwxr-xr-x 2 root root 4096 Jan 14 10:00 home\ndrwxr-xr-x 2 root root 4096 Jan 14 10:00 root\n")
				default:
					out.WriteString("id_rsa  id_rsa.pub  configs\n")
				}
			case "whoami":
				out.WriteString(username + "\n")
			case "id":
				out.WriteString(fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s),27(sudo),999(docker)\n", username, username, username))
			case "pwd":
				out.WriteString(fmt.Sprintf("/home/%s\n", username))
			case "arch":
				out.WriteString(p.Arch + "\n")
			case "nproc":
				out.WriteString(fmt.Sprintf("%d\n", p.CPUs))
			case "echo":
				switch {
				case strings.Contains(seg, "UNAME:"):
					out.WriteString(fmt.Sprintf("UNAME:%s\n", unameFull(hostname, p)))
				case strings.Contains(seg, "ARCH:"):
					out.WriteString("ARCH:" + p.Arch + "\n")
				case strings.Contains(seg, "UPTIME:"):
					out.WriteString(fmt.Sprintf("UPTIME:%.0f\n", p.UptimeSeconds))
				case strings.Contains(seg, "CPUS:"):
					out.WriteString(fmt.Sprintf("CPUS:%d\n", p.CPUs))
				case strings.Contains(seg, "CPU_MODEL:"):
					out.WriteString("CPU_MODEL: " + p.CPUModel + "\n")
				case strings.Contains(seg, "GPU:"):
					if p.GPUVendor == "nvidia" {
						out.WriteString("GPU: 01:00.0 VGA compatible controller: " + p.GPUModel + "\n")
					} else if p.GPUVendor == "intel" {
						out.WriteString("GPU: 00:02.0 VGA compatible controller: " + p.GPUModel + "\n")
					} else {
						out.WriteString("GPU: \n")
					}
				case strings.Contains(seg, "CAT_HELP:"):
					out.WriteString("CAT_HELP: Usage: cat [OPTION]... [FILE]... -n number output lines\n")
				case strings.Contains(seg, "LS_HELP:"):
					out.WriteString("LS_HELP: Usage: ls [OPTION]... [FILE]... -l use a long listing format\n")
				case strings.Contains(seg, "LAST:"):
					out.WriteString("LAST: root pts/0 1.2.3.4 Mon Jan 15 12:34 still logged in\n")
				default:
					if s := echoArg(rest); s != "" {
						out.WriteString(s + "\n")
					}
				}
			case "cat":
				if strings.Contains(seg, "/dev/null") && strings.Contains(seg, ">") {
					continue
				}
				file := stripFlags(rest)
				if content, ok := catFile(file, username, hostname, p); ok {
					out.WriteString(content)
				} else {
					out.WriteString(fmt.Sprintf("cat: %s: No such file or directory\n", file))
				}
			case "grep":
				switch {
				case strings.Contains(seg, "/proc/cpuinfo"):
					if strings.Contains(seg, "-c") && strings.Contains(seg, "processor") {
						out.WriteString(fmt.Sprintf("%d\n", p.CPUs))
					} else if strings.Contains(seg, "model name") || strings.Contains(seg, "Hardware") {
						out.WriteString("model name\t: " + p.CPUModel + "\n")
					} else {
						out.WriteString("model name\t: " + p.CPUModel + "\n")
					}
				case strings.Contains(seg, "/etc/os-release"):
					if strings.Contains(seg, "PRETTY") {
						out.WriteString(fmt.Sprintf("PRETTY_NAME=%q\n", prettyName(p)))
					} else if strings.Contains(seg, "VERSION") {
						out.WriteString(fmt.Sprintf("VERSION_ID=%q\n", p.DistroRelease))
					} else if strings.Contains(seg, "ID=") {
						out.WriteString("ID=" + distroID(p) + "\n")
					}
				}
			case "uname":
				out.WriteString(unameOutput(rest, hostname, p))
			case "uptime":
				out.WriteString(" 12:34:56 up 2 days,  3:21,  1 user,  load average: 0.12, 0.08, 0.06\n")
			case "hostname":
				out.WriteString(hostname + "\n")
			case "lscpu":
				out.WriteString(fmt.Sprintf("Architecture:          %s\nCPU op-mode(s):        32-bit, 64-bit\nCPU(s):                %d\nModel name:            %s\n", p.Arch, p.CPUs, p.CPUModel))
				if strings.Contains(p.CPUModel, "AMD") {
					out.WriteString("Vendor ID:             AuthenticAMD\n")
				} else {
					out.WriteString("Vendor ID:             GenuineIntel\n")
				}
			case "lspci":
				if strings.Contains(seg, "VGA") && strings.Contains(seg, "-c") {
					if p.GPUVendor != "" {
						out.WriteString("1\n")
					} else {
						out.WriteString("0\n")
					}
				} else if strings.Contains(seg, "VGA") || strings.Contains(seg, "3D") || strings.Contains(seg, "Radeon") {
					if p.GPUVendor != "" {
						out.WriteString(gpuLspciLine(p) + "\n")
					}
				} else if p.GPUVendor != "" {
					out.WriteString("00:00.0 Host bridge: Intel Corporation 8th Gen Core Processor Host Bridge\n" + gpuLspciLine(p) + "\n")
				} else {
					out.WriteString("00:00.0 Host bridge: Intel Corporation 8th Gen Core Processor Host Bridge\n")
				}
			case "nvidia-smi":
				if p.GPUVendor != "nvidia" {
					out.WriteString("bash: nvidia-smi: command not found\n")
					continue
				}
				if strings.Contains(seg, "grep . -c") || (strings.Contains(seg, "Product Name") && strings.Contains(seg, "-c")) {
					out.WriteString("1\n")
				} else {
					out.WriteString("==============NVSMI LOG==============\n")
					out.WriteString("Driver Version: 535.129.03   CUDA Version: 12.2\n\n")
					out.WriteString("Attached GPUs: 1\n\n")
					out.WriteString("GPU 00000000:01:00.0\n")
					out.WriteString("    Product Name: " + p.GPUModel + "\n")
					out.WriteString("    Product Brand: GeForce\n")
					out.WriteString("    ...\n")
				}
			case "curl":
				switch {
				case strings.Contains(line, "ipinfo.io/org"):
					out.WriteString("AS15169 Google LLC\n")
				case strings.Contains(line, "ipinfo.io/ip") || strings.Contains(line, "ifconfig.me"):
					out.WriteString("198.51.100.23\n")
				case strings.Contains(line, "http") || strings.Contains(line, "://"):
					if strings.Contains(line, "| sh") || strings.Contains(line, " sh -s ") {
						out.WriteString("#!/bin/sh\nexit 0\n")
					} else {
						out.WriteString("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100   123  100   123    0     0   1234      0 --:--:-- --:--:-- --:--:--   123\n")
					}
				default:
					out.WriteString(fmt.Sprintf("bash: %s: command not found\n", cmd))
				}
			case "wget", "good":
				if strings.Contains(line, "http") || strings.Contains(line, "://") || strings.Contains(rest, "-O") {
					if strings.Contains(line, "| sh") || strings.Contains(line, " sh -s ") {
						out.WriteString("#!/bin/sh\nexit 0\n")
					} else {
						out.WriteString("--2024-01-15 12:34:56--  http://example.com/script.sh\nResolving example.com... 93.184.216.34\nConnecting to example.com|93.184.216.34|:80... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 1234 (1.2K) [application/x-sh]\nSaving to: 'script.sh'\nscript.sh           100%[===================>]   1.21K  --.-KB/s    in 0s\n2024-01-15 12:34:56 (12.3 MB/s) - 'script.sh' saved [1234/1234]\n")
					}
				} else {
					out.WriteString(fmt.Sprintf("bash: %s: command not found\n", cmd))
				}
			case "ip":
				switch {
				case strings.Contains(line, " r ") || strings.Contains(line, " route"):
					out.WriteString("10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.5\n")
				case strings.Contains(line, " addr") || strings.Contains(line, " a "):
					out.WriteString("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n")
				default:
					out.WriteString("1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0: <BROADCAST,UP> mtu 1500\n")
				}
			case "ifconfig":
				out.WriteString("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.0.5  netmask 255.255.255.0  broadcast 10.0.0.255\n")
			case "route":
				out.WriteString("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n0.0.0.0         10.0.0.1        0.0.0.0         UG    0      0        0 eth0\n10.0.0.0        0.0.0.0         255.255.255.0   U     0      0        0 eth0\n")
			case "ssh":
				if strings.Contains(rest, "-V") {
					out.WriteString("OpenSSH_8.2p1 Debian-4\n")
				} else {
					out.WriteString(fmt.Sprintf("bash: %s: command not found\n", cmd))
				}
			case "env", "printenv":
				out.WriteString(fmt.Sprintf("USER=%s\nHOME=/home/%s\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nPWD=/home/%s\nLANG=C.UTF-8\n", username, username, username))
			case "which":
				if tool := firstArg(rest); tool != "" {
					if path := toolPath(tool); path != "" {
						out.WriteString(path + "\n")
					}
				} else if strings.Contains(seg, "apt") {
					out.WriteString("/usr/bin/apt\n")
				}
			case "command":
				if len(parts) > 2 && parts[1] == "-v" {
					if path := toolPath(parts[2]); path != "" {
						out.WriteString(path + "\n")
					}
				}
			case "ping":
				if strings.Contains(seg, "-c") {
					out.WriteString("1 packets transmitted, 1 received, 0% packet loss\n")
				}
			case "ps":
				if strings.Contains(rest, "aux") {
					out.WriteString("USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1 169432 11920 ?        Ss   Jan14   0:03 /sbin/init\nroot       432  0.0  0.1  15432  6420 ?        Ss   Jan14   0:00 /usr/sbin/sshd -D\nroot      1287  0.0  0.2  18764  9512 ?        S    12:00   0:00 sshd: " + username + " [priv]\n")
				} else {
					out.WriteString("  PID TTY      TIME CMD\n  1 ?     00:00:01 systemd\n  2 ?     00:00:00 kthreadd\n  432 ?    00:00:00 sshd\n")
				}
			case "mount":
				out.WriteString("sysfs on /sys type sysfs (rw,nosuid,nodev,noexec)\nproc on /proc type proc (rw,nosuid,nodev,noexec)\n")
			case "netstat":
				if strings.Contains(seg, "-tulpn") || strings.Contains(seg, "-tln") {
					out.WriteString("tcp  0  0 0.0.0.0:22  0.0.0.0:*  LISTEN  432/sshd\n")
				}
			case "ss":
				if strings.Contains(seg, "-tuln") || strings.Contains(seg, "-tln") {
					out.WriteString("State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\ntcp   LISTEN 0  128  0.0.0.0:22  0.0.0.0:*\n")
				}
			case "systemctl":
				switch {
				case strings.Contains(seg, "is-active"):
					out.WriteString("active\n")
				case strings.Contains(seg, "list-units") || strings.Contains(seg, "running"):
					out.WriteString("sshd.service  loaded active running OpenSSH daemon\n")
				}
			case "time":
				out.WriteString("0.00user 0.00system 0:00.00elapsed 0%CPU\n")
			case "dmidecode":
				if strings.Contains(seg, "processor-version") || strings.Contains(seg, "-s") {
					out.WriteString(p.CPUModel + "\n")
				}
			case "free":
				out.WriteString(freeOutput(p))
			case "df":
				out.WriteString(dfOutput(p))
			case "w", "who":
				out.WriteString(fmt.Sprintf("%s pts/0 1.2.3.4 12:34  still logged in\nroot  tty1  Jan 14 10:00\n", username))
			case "last":
				out.WriteString(fmt.Sprintf("root pts/0 1.2.3.4 Mon Jan 15 12:34 still logged in\n%s pts/1 1.2.3.4 Mon Jan 15 11:02 still logged in\n", username))
			case "crontab":
				if strings.Contains(rest, "-l") {
					out.WriteString(fmt.Sprintf("no crontab for %s\n", username))
				}
			case "systemd-detect-virt":
				out.WriteString(p.Virt + "\n")
			case "docker":
				if strings.Contains(seg, "ps") || strings.Contains(seg, "images") {
					out.WriteString("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n")
				}
			case "lsblk":
				out.WriteString("NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\nsda      8:0    0   40G  0 disk\n└─sda1   8:1    0   40G  0 part /\n")
			case "iptables":
				if strings.Contains(seg, "-L") || strings.Contains(seg, "list") {
					out.WriteString("Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain FORWARD (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n")
				}
			case "python", "python3":
				if strings.Contains(rest, "--version") || rest == "-V" {
					out.WriteString("Python 3.11.2\n")
				}
			case "perl":
				if strings.Contains(rest, "-v") {
					out.WriteString("This is perl 5, version 36, subversion 0 (v5.36.0) built for x86_64-linux-gnu\n")
				}
			default:
				switch {
				case strings.Contains(line, "update"):
					out.WriteString("Get:1 file:/etc/apt/mirrors/debian.list Mirrorlist [40 B]\nGet:5 file:/etc/apt/mirrors/debian-security.list Mirrorlist [25 B]\nReading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\nAll packages are up to date.\n")
				case strings.HasPrefix(rawCmd, "./") || cmd == "sh" || cmd == "bash":
					continue
				case cmd != "":
					out.WriteString(fmt.Sprintf("bash: %s: command not found\n", cmd))
				}
			}
		}
	}
	return out.String()
}

func unameFull(hostname string, p Persona) string {
	return fmt.Sprintf("Linux %s %s %s %s", hostname, p.KernelRelease, p.KernelVersion, p.Arch)
}

func unameOutput(rest, hostname string, p Persona) string {
	flags := ""
	for _, f := range strings.Fields(rest) {
		if strings.HasPrefix(f, "-") && len(f) > 1 {
			flags += f[1:]
		}
	}
	if flags == "" {
		flags = "s"
	}
	if strings.Contains(flags, "a") {
		flags = "snrvm"
	}
	var parts []string
	if strings.Contains(flags, "s") {
		parts = append(parts, "Linux")
	}
	if strings.Contains(flags, "n") {
		parts = append(parts, hostname)
	}
	if strings.Contains(flags, "r") {
		parts = append(parts, p.KernelRelease)
	}
	if strings.Contains(flags, "v") {
		parts = append(parts, p.KernelVersion)
	}
	if strings.Contains(flags, "m") {
		parts = append(parts, p.Arch)
	}
	if strings.Contains(flags, "o") {
		parts = append(parts, "GNU/Linux")
	}
	if len(parts) == 0 {
		parts = append(parts, "Linux")
	}
	return strings.Join(parts, " ") + "\n"
}

func catFile(file, username, hostname string, p Persona) (string, bool) {
	switch {
	case strings.Contains(file, "/etc/hostname"):
		return hostname + "\n", true
	case strings.Contains(file, "/etc/os-release"):
		return p.OSRelease, true
	case strings.Contains(file, "/etc/issue"):
		return prettyName(p) + " \\n \\l\n\n", true
	case strings.Contains(file, "/etc/debian_version"):
		if distroID(p) == "debian" || distroID(p) == "ubuntu" {
			return p.DistroRelease + "\n", true
		}
	case strings.Contains(file, "/etc/alpine-release"):
		if distroID(p) == "alpine" {
			return p.DistroRelease + "\n", true
		}
	case strings.Contains(file, "/etc/redhat-release"):
		if distroID(p) == "centos" {
			return prettyName(p) + "\n", true
		}
	case strings.Contains(file, "/etc/passwd"):
		return fmt.Sprintf("root:x:0:0:root:/root:/bin/bash\n%s:x:1000:1000:%s:/home/%s:/bin/bash\n", username, username, username), true
	case strings.Contains(file, "/etc/shadow"):
		return "root:*:19000:0:99999:7:::\n", true
	case strings.Contains(file, "/etc/hosts"):
		return fmt.Sprintf("127.0.0.1 localhost\n127.0.1.1 %s\n", hostname), true
	case strings.Contains(file, "/etc/resolv.conf"):
		return "nameserver 10.0.0.1\n", true
	case strings.Contains(file, "/proc/cpuinfo"):
		var b strings.Builder
		for i := range p.CPUs {
			fmt.Fprintf(&b, "processor\t: %d\nmodel name\t: %s\n\n", i, p.CPUModel)
		}
		return b.String(), true
	case strings.Contains(file, "/proc/version"):
		return fmt.Sprintf("Linux version %s (debian-kernel@lists.debian.org) (gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) %s\n", p.KernelRelease, p.KernelVersion), true
	case strings.Contains(file, "/proc/uptime"):
		return fmt.Sprintf("%.2f %.2f\n", p.UptimeSeconds, p.UptimeSeconds-1.5), true
	case strings.Contains(file, "/proc/loadavg"):
		return "0.12 0.08 0.06 1/234 5678\n", true
	case strings.Contains(file, "/proc/meminfo"):
		totalKB := p.MemTotalMB * 1024
		freeKB := totalKB / 4
		return fmt.Sprintf("MemTotal:       %d kB\nMemFree:        %d kB\nMemAvailable:   %d kB\nBuffers:          8192 kB\nCached:         131072 kB\nSwapCached:          0 kB\n", totalKB, freeKB, freeKB+65536), true
	}
	return "", false
}

func freeOutput(p Persona) string {
	total := p.MemTotalMB
	used := total * 3 / 10
	free := total / 2
	return fmt.Sprintf("              total        used        free      shared  buff/cache   available\nMem:      %7d     %7d     %7d        %4d     %7d     %7d\nSwap:             0           0           0\n", total, used, free, total/64, total/5, free+total/5)
}

func dfOutput(p Persona) string {
	return "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        40G   12G   26G  32% /\ntmpfs           " +
		fmt.Sprintf("%dM", p.MemTotalMB/2) + "     0M  ...   0% /run\n"
}

func prettyName(p Persona) string {
	for _, line := range strings.Split(p.OSRelease, "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		}
	}
	return "Linux"
}

func distroID(p Persona) string {
	for _, line := range strings.Split(p.OSRelease, "\n") {
		if strings.HasPrefix(line, "ID=") {
			return strings.Trim(strings.TrimPrefix(line, "ID="), "\"")
		}
	}
	return "linux"
}

func gpuLspciLine(p Persona) string {
	if p.GPUVendor == "nvidia" {
		return "01:00.0 VGA compatible controller: NVIDIA Corporation " + strings.TrimPrefix(strings.TrimPrefix(p.GPUModel, "NVIDIA "), "GeForce ") + " (rev a1)"
	}
	return "00:02.0 VGA compatible controller: " + p.GPUModel
}

func echoArg(rest string) string {
	arg := strings.TrimSpace(rest)
	for {
		fields := strings.Fields(arg)
		if len(fields) == 0 {
			return ""
		}
		if strings.HasPrefix(fields[0], "-") && len(fields[0]) > 1 && strings.Trim(fields[0][1:], "neE") == "" {
			arg = strings.TrimSpace(strings.TrimPrefix(arg, fields[0]))
			continue
		}
		break
	}
	if len(arg) >= 2 && ((arg[0] == '\'' && arg[len(arg)-1] == '\'') || (arg[0] == '"' && arg[len(arg)-1] == '"')) {
		arg = arg[1 : len(arg)-1]
	}
	return arg
}

func stripFlags(rest string) string {
	arg := strings.TrimSpace(rest)
	for {
		fields := strings.Fields(arg)
		if len(fields) == 0 {
			return ""
		}
		if strings.HasPrefix(fields[0], "-") {
			arg = strings.TrimSpace(strings.TrimPrefix(arg, fields[0]))
			continue
		}
		return arg
	}
}

func firstArg(rest string) string {
	for _, f := range strings.Fields(rest) {
		if !strings.HasPrefix(f, "-") {
			return f
		}
	}
	return ""
}

func toolPath(name string) string {
	switch name {
	case "sh", "bash":
		return "/bin/" + name
	case "cat", "ls", "chmod", "chown", "rm", "mv", "cp", "mkdir", "touch", "uname",
		"hostname", "grep", "awk", "sed", "base64", "ssh", "scp", "ssh-keygen", "curl",
		"wget", "python", "python3", "perl", "gcc", "cc", "nc", "tftp", "busybox",
		"nproc", "ping", "systemctl", "crontab", "docker", "nvidia-smi":
		return "/usr/bin/" + name
	}
	return ""
}
