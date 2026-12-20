package services

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/payloads"
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/shell"
)

const (
	tcpIdleTimeout         = 2 * time.Minute
	maxTelnetLine          = 64 << 10
	maxMemcachedItemSize   = 64 << 10
	maxMemcachedStoreBytes = 1 << 20
	maxMemcachedItems      = 256
)

func telnetReadLine(rd *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		c, err := rd.ReadByte()
		if err != nil {
			if len(b.String()) > 0 {
				return b.String(), nil
			}
			return "", err
		}
		if c == 0xff {
			cmd, err := rd.ReadByte()
			if err != nil {
				return "", err
			}
			switch cmd {
			case 0xfa: // IAC SB: skip subnegotiation until IAC SE
				for {
					sc, err := rd.ReadByte()
					if err != nil {
						return "", err
					}
					if sc != 0xff {
						continue
					}
					next, err := rd.ReadByte()
					if err != nil {
						return "", err
					}
					if next == 0xf0 { // IAC SE
						break
					}
				}
			case 0xfb, 0xfc, 0xfd, 0xfe: // WILL/WONT/DO/DONT take one option byte.
				if _, err := rd.ReadByte(); err != nil {
					return "", err
				}
			case 0xff: // escaped 0xff
				if b.Len() < maxTelnetLine {
					b.WriteByte(0xff)
				}
			}
			continue
		}
		if c == '\n' {
			return strings.TrimRight(b.String(), "\r"), nil
		}
		if c == '\r' || c == 0 || c == 0x7f || (c < 0x20 && c != '\t') {
			continue
		}
		if b.Len() < maxTelnetLine {
			b.WriteByte(c)
		}
	}
}

func writeCRLF(w io.Writer, s string) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\n", "\r\n")
	_, _ = io.WriteString(w, s)
}

// TelnetHandler returns a TCP connection handler capturing credentials and shell commands.
func TelnetHandler(log *servicelog.Log) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		ip := splitAddr(conn.RemoteAddr().String())
		persona := shell.PersonaForSession(ip + ":" + time.Now().Format("150405"))
		hostname := persona.Hostname
		sid := "tel-" + randomConnID()
		_ = conn.SetDeadline(time.Now().Add(tcpIdleTimeout))
		writeCRLF(conn, "\r\n"+hostname+" telnetd\r\n\r\n"+hostname+" login: ")
		rd := bufio.NewReader(conn)
		user, err := telnetReadLine(rd)
		if err != nil {
			return
		}
		user = strings.TrimSpace(user)
		if user == "" {
			user = "root"
		}
		writeCRLF(conn, "Password: ")
		pass, err := telnetReadLine(rd)
		if err != nil {
			pass = ""
		}
		writeLog(log, servicelog.Event{
			Time:      time.Now().Unix(),
			Service:   "telnet",
			RemoteIP:  ip,
			Protocol:  "telnet",
			ConnID:    sid,
			Method:    "password",
			Path:      user,
			Status:    200,
			Body:      pass,
			Artifacts: loot.Extract(pass + " " + user),
			Extra: map[string]string{
				"username":   user,
				"session_id": sid,
				"hostname":   hostname,
				"persona":    persona.Name,
			},
		})
		state := shell.NewSession(user, hostname, persona)
		state.RemoteIP = ip
		if log != nil {
			state.Downloader = payloads.ForDir(log.Dir())
		}
		writeCRLF(conn, "\r\nWelcome to "+hostname+"\r\n")
		prompt := func() string {
			suffix := "$"
			if user == "root" {
				suffix = "#"
			}
			return user + "@" + hostname + ":" + state.PromptPath() + suffix + " "
		}
		writeCRLF(conn, prompt())
		for {
			_ = conn.SetDeadline(time.Now().Add(tcpIdleTimeout))
			line, err := telnetReadLine(rd)
			if err != nil {
				return
			}
			if strings.TrimSpace(line) == "" {
				writeCRLF(conn, prompt())
				continue
			}
			if strings.TrimSpace(line) == "exit" || strings.TrimSpace(line) == "logout" || strings.TrimSpace(line) == "quit" {
				logCommandTCP(log, "telnet", "telnet", sid, ip, user, line, "", 0, telnetCommandExtra(user, hostname, persona, state.Cwd))
				return
			}
			t0 := time.Now()
			out := state.Emulate(line)
			dur := time.Since(t0)
			logCommandTCP(log, "telnet", "telnet", sid, ip, user, line, out, dur, telnetCommandExtra(user, hostname, persona, state.Cwd))
			if out != "" {
				writeCRLF(conn, out)
			}
			writeCRLF(conn, prompt())
		}
	}
}

func telnetCommandExtra(user, hostname string, persona shell.Persona, cwd string) map[string]string {
	extra := map[string]string{
		"username": user,
		"hostname": hostname,
		"persona":  persona.Name,
		"cwd":      cwd,
	}
	if persona.Container != "" {
		extra["container"] = persona.Container
	}
	return extra
}

func logCommandTCP(log *servicelog.Log, service, protocol, sid, ip, user, command, out string, dur time.Duration, extra map[string]string) {
	evExtra := map[string]string{
		"username":   user,
		"session_id": sid,
	}
	for k, v := range extra {
		evExtra[k] = v
	}
	writeLog(log, servicelog.Event{
		Time:       time.Now().Unix(),
		Service:    service,
		RemoteIP:   ip,
		Protocol:   protocol,
		ConnID:     sid,
		Method:     "command",
		Path:       command,
		Status:     200,
		DurationMs: dur.Milliseconds(),
		Body:       command,
		Response:   out,
		Artifacts:  loot.Extract(command),
		Extra:      evExtra,
	})
}

func writeLog(log *servicelog.Log, ev servicelog.Event) {
	if log != nil {
		_ = log.Write(ev)
	}
}

// MemcachedHandler emulates the memcached text protocol and captures commands/data.
func MemcachedHandler(log *servicelog.Log) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		ip := splitAddr(conn.RemoteAddr().String())
		sid := "mc-" + randomConnID()
		rd := bufio.NewReader(conn)
		items := map[string]string{}
		storedBytes := 0
		for {
			_ = conn.SetDeadline(time.Now().Add(tcpIdleTimeout))
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			cmd := strings.ToLower(fields[0])
			t0 := time.Now()
			key := ""
			if len(fields) > 1 {
				key = fields[1]
			}
			var resp string
			var data string
			switch cmd {
			case "stats":
				resp = "STAT pid 1\r\nSTAT uptime 345678\r\nSTAT time " + strconv.FormatInt(time.Now().Unix(), 10) + "\r\nSTAT version 1.6.22\r\nSTAT libevent 2.1.12-stable\r\nSTAT curr_connections 5\r\nSTAT total_connections 1234\r\nSTAT cmd_get 100\r\nSTAT cmd_set 50\r\nSTAT bytes 1024\r\nEND\r\n"
			case "version":
				resp = "VERSION 1.6.22\r\n"
			case "get", "gets":
				var sb strings.Builder
				for _, k := range fields[1:] {
					if v, ok := items[k]; ok {
						sb.WriteString("VALUE " + k + " 0 " + strconv.Itoa(len(v)) + "\r\n" + v + "\r\n")
					}
				}
				sb.WriteString("END\r\n")
				resp = sb.String()
			case "set", "add", "replace", "append", "prepend", "cas":
				if len(fields) >= 5 {
					n, nerr := strconv.Atoi(fields[4])
					if nerr != nil || n < 0 {
						resp = "ERROR\r\n"
						break
					}
					if n > maxMemcachedItemSize {
						if _, err := io.CopyN(io.Discard, rd, int64(n)+2); err != nil {
							return
						}
						resp = "SERVER_ERROR object too large for cache\r\n"
						break
					}
					buf := make([]byte, n+2)
					if _, err := io.ReadFull(rd, buf); err != nil {
						return
					}
					data = string(buf[:n])
					existing, exists := items[key]
					candidate := data
					switch cmd {
					case "append":
						if !exists {
							resp = "NOT_STORED\r\n"
							goto replyMemcached
						}
						candidate = existing + data
					case "prepend":
						if !exists {
							resp = "NOT_STORED\r\n"
							goto replyMemcached
						}
						candidate = data + existing
					case "add":
						if exists {
							resp = "NOT_STORED\r\n"
							goto replyMemcached
						}
					case "replace":
						if !exists {
							resp = "NOT_STORED\r\n"
							goto replyMemcached
						}
					}
					if len(candidate) > maxMemcachedItemSize {
						resp = "SERVER_ERROR object too large for cache\r\n"
						break
					}
					newBytes := storedBytes
					if exists {
						newBytes -= len(existing)
					}
					newBytes += len(candidate)
					if newBytes > maxMemcachedStoreBytes || (!exists && len(items) >= maxMemcachedItems) {
						resp = "SERVER_ERROR out of memory storing object\r\n"
						break
					}
					items[key] = candidate
					storedBytes = newBytes
					resp = "STORED\r\n"
				} else {
					resp = "ERROR\r\n"
				}
			case "delete":
				if existing, ok := items[key]; ok {
					delete(items, key)
					storedBytes -= len(existing)
					resp = "DELETED\r\n"
				} else {
					resp = "NOT_FOUND\r\n"
				}
			case "flush_all":
				items = map[string]string{}
				storedBytes = 0
				resp = "OK\r\n"
			case "incr", "decr", "touch":
				resp = "TOUCHED\r\n"
				if cmd == "incr" || cmd == "decr" {
					resp = "NOT_FOUND\r\n"
				}
			case "quit":
				logCommandTCP(log, "memcached", "memcached", sid, ip, "", line, "", time.Since(t0), nil)
				return
			default:
				resp = "ERROR\r\n"
			}
		replyMemcached:
			noReply := len(fields) > 0 && strings.EqualFold(fields[len(fields)-1], "noreply")
			if !noReply {
				_, _ = io.WriteString(conn, resp)
			}
			art := loot.Extract(line + " " + data)
			ev := servicelog.Event{
				Time:       time.Now().Unix(),
				Service:    "memcached",
				RemoteIP:   ip,
				Protocol:   "memcached",
				Method:     cmd,
				Path:       key,
				Status:     200,
				DurationMs: time.Since(t0).Milliseconds(),
				Body:       line + "\n" + data,
				Response:   resp,
				Artifacts:  art,
				Extra: map[string]string{
					"session_id": sid,
				},
			}
			if data != "" {
				sum := sha256.Sum256([]byte(data))
				ev.Extra["data_size"] = strconv.Itoa(len(data))
				ev.Extra["data_sha256"] = hex.EncodeToString(sum[:])
			}
			writeLog(log, ev)
		}
	}
}
