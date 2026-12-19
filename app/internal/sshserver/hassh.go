package sshserver

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"ssh-honeypot/internal/servicelog"
)

// sniffConn wraps an incoming SSH connection and passively parses the client
// banner and KEXINIT packet to record HASSH and advertised algorithms without
// consuming bytes from the SSH library.
type sniffConn struct {
	net.Conn
	mu      sync.Mutex
	parser  *sshHandshakeParser
	onClose func()
}

func (c *sniffConn) Close() error {
	err := c.Conn.Close()
	if c.onClose != nil {
		c.onClose()
		c.onClose = nil
	}
	return err
}

func (c *sniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		c.parser.feed(p[:n])
		c.mu.Unlock()
	}
	return n, err
}

type sshHandshakeParser struct {
	buf    []byte
	banner string
	done   bool
	onDone func(banner string, info kexInitInfo)
}

type kexInitInfo struct {
	Kex     string
	HostKey string
	EncC2S  string
	EncS2C  string
	MacC2S  string
	MacS2C  string
	CompC2S string
	CompS2C string
	Hassh   string
}

func (p *sshHandshakeParser) feed(data []byte) {
	if p.done {
		return
	}
	p.buf = append(p.buf, data...)
	for !p.done {
		if p.banner == "" {
			idx := bytes.IndexByte(p.buf, '\n')
			if idx < 0 {
				if len(p.buf) > 512 {
					p.done = true
				}
				return
			}
			line := strings.TrimRight(string(p.buf[:idx]), "\r")
			p.buf = p.buf[idx+1:]
			if strings.HasPrefix(line, "SSH-") {
				p.banner = line
			}
			continue
		}
		if len(p.buf) < 4 {
			return
		}
		pktLen := binary.BigEndian.Uint32(p.buf[:4])
		if pktLen < 2 || pktLen > 35000 {
			p.done = true
			return
		}
		total := 4 + int(pktLen)
		if len(p.buf) < total {
			return
		}
		padLen := int(p.buf[4])
		if padLen > int(pktLen)-1 {
			p.done = true
			return
		}
		payload := p.buf[5 : total-padLen]
		p.buf = p.buf[total:]
		if len(payload) == 0 || payload[0] != 20 {
			// Skip non-KEXINIT packets until we find msg 20.
			continue
		}
		info, ok := parseKexInit(payload)
		if !ok {
			p.done = true
			return
		}
		p.done = true
		if p.onDone != nil {
			p.onDone(p.banner, info)
		}
	}
}

func parseKexInit(payload []byte) (kexInitInfo, bool) {
	// msg(1) + cookie(16) + 10 name-lists + boolean + uint32 reserved
	b := payload[1:]
	if len(b) < 16 {
		return kexInitInfo{}, false
	}
	b = b[16:]
	lists := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		if len(b) < 4 {
			return kexInitInfo{}, false
		}
		n := int(binary.BigEndian.Uint32(b[:4]))
		b = b[4:]
		if n < 0 || len(b) < n {
			return kexInitInfo{}, false
		}
		lists = append(lists, string(b[:n]))
		b = b[n:]
	}
	info := kexInitInfo{
		Kex: lists[0], HostKey: lists[1],
		EncC2S: lists[2], EncS2C: lists[3],
		MacC2S: lists[4], MacS2C: lists[5],
		CompC2S: lists[6], CompS2C: lists[7],
	}
	h := md5.Sum([]byte(info.Kex + ";" + info.EncC2S + ";" + info.MacC2S + ";" + info.CompC2S))
	info.Hassh = hex.EncodeToString(h[:])
	return info, true
}

func newSniffConn(conn net.Conn, log *servicelog.Log, ip string, onClose func()) net.Conn {
	connID := fmt.Sprintf("%x", time.Now().UnixNano())
	parser := &sshHandshakeParser{}
	parser.onDone = func(banner string, info kexInitInfo) {
		if log == nil {
			return
		}
		extra := map[string]string{
			"client_banner":        banner,
			"hassh":                info.Hassh,
			"hassh_kex":            info.Kex,
			"hassh_enc":            info.EncC2S,
			"hassh_mac":            info.MacC2S,
			"hassh_comp":           info.CompC2S,
			"server_host_key_algs": info.HostKey,
			"enc_s2c":              info.EncS2C,
		}
		ev := servicelog.Event{
			Time:     time.Now().Unix(),
			Service:  "ssh",
			RemoteIP: ip,
			Protocol: "ssh",
			Method:   "handshake",
			ConnID:   connID,
			Path:     "ssh",
			Status:   200,
			Body:     banner,
			Extra:    extra,
		}
		_ = log.Write(ev)
	}
	return &sniffConn{Conn: conn, parser: parser, onClose: onClose}
}
