package sshserver

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"ssh-honeypot/internal/config"
	"ssh-honeypot/internal/servicelog"
)

func buildKexInitPacket() []byte {
	var payload bytes.Buffer
	payload.WriteByte(20)
	payload.Write(make([]byte, 16)) // cookie
	for _, list := range []string{"curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-512", "none", "none", "", ""} {
		_ = binary.Write(&payload, binary.BigEndian, uint32(len(list)))
		payload.WriteString(list)
	}
	payload.WriteByte(0)
	_ = binary.Write(&payload, binary.BigEndian, uint32(0))
	padLen := 8
	pktLen := 1 + payload.Len() + padLen
	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.BigEndian, uint32(pktLen))
	pkt.WriteByte(byte(padLen))
	pkt.Write(payload.Bytes())
	pkt.Write(make([]byte, padLen))
	return pkt.Bytes()
}

func TestSSHHandshakeMalformedPadding(t *testing.T) {
	p := &sshHandshakeParser{}
	p.feed([]byte("SSH-2.0-BadBot\r\n"))
	// pktLen=2, padding_length=5 is invalid and must not panic.
	p.feed([]byte{0, 0, 0, 2, 5, 0})
	if !p.done {
		t.Fatal("parser accepted malformed packet")
	}
}

func TestSSHHandshakeParser(t *testing.T) {
	var info kexInitInfo
	banner := ""
	p := &sshHandshakeParser{}
	p.onDone = func(b string, i kexInitInfo) { banner, info = b, i }
	p.feed([]byte("SSH-2.0-TestBot_1.0\r\n"))
	p.feed(buildKexInitPacket())
	if banner != "SSH-2.0-TestBot_1.0" {
		t.Fatalf("banner = %q", banner)
	}
	if info.Kex != "curve25519-sha256" || info.EncC2S != "aes128-ctr" || info.MacC2S != "hmac-sha2-256" || info.Hassh == "" {
		t.Fatalf("info = %+v", info)
	}
	// HASSH = md5(kex;enc_c2s;mac_c2s;comp_c2s); checked via stable length and non-zero.
	if len(info.Hassh) != 32 {
		t.Fatalf("hassh = %q", info.Hassh)
	}
}

func startTestSSHServer(t *testing.T, log *servicelog.Log) (string, func()) {
	t.Helper()
	cfg := config.Default()
	cfg.Host = net.ParseIP("127.0.0.1")
	cfg.Port = 0
	cfg.KeyPath = t.TempDir() + "/id_rsa"
	cfg.Mode = config.ModeFakeShell
	cfg.LogCommands = true
	srv, err := New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func dialTestSSH(t *testing.T, addr string) *gossh.Client {
	t.Helper()
	cfg := &gossh.ClientConfig{
		User:            "root",
		Auth:            []gossh.AuthMethod{gossh.Password("toor")},
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	c, err := gossh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func waitEvents(t *testing.T, log *servicelog.Log, pred func([]servicelog.Event) bool) []servicelog.Event {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var evs []servicelog.Event
	for time.Now().Before(deadline) {
		evs, _ = log.Query(servicelog.Filter{Service: "ssh", Limit: 200})
		if pred(evs) {
			return evs
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout waiting events: %+v", evs)
	return nil
}

func TestSSHExecStateHasshAndSFTP(t *testing.T) {
	log, err := servicelog.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addr, stop := startTestSSHServer(t, log)
	defer stop()

	client := dialTestSSH(t, addr)
	defer client.Close()

	// Exec command that writes and appends to a virtual file (stateful emulator).
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.CombinedOutput("echo hello > /tmp/x; echo world >> /tmp/x; cat /tmp/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	if string(out) != "hello\nworld\n" {
		t.Fatalf("exec output = %q", out)
	}
	// Session state (virtual FS) is shared by channels on the same connection.
	sess2, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out2, err := sess2.CombinedOutput("test -f /tmp/x && echo exists")
	_ = sess2.Close()
	if err != nil || string(out2) != "exists\n" {
		t.Fatalf("state persistence output = %q err=%v", out2, err)
	}

	// SCP upload capture: raw exec scp -t with protocol handshake.
	scpSess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := scpSess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	scpOut, err := scpSess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = scpSess.Start(`scp -qt "/tmp/payload.sh"`)
	// wait for initial ack byte
	var ack [1]byte
	if _, err := io.ReadFull(scpOut, ack[:]); err != nil && err != io.EOF {
		// Server writes ack before reading line; may arrive after write.
	}
	payload := "#!/bin/sh\nid\n"
	_, _ = io.WriteString(stdin, "C0644 "+strconv.Itoa(len(payload))+" payload.sh\n")
	_, _ = io.WriteString(stdin, payload)
	_, _ = stdin.Write([]byte{0})
	_ = stdin.Close()
	_ = scpSess.Wait()

	// SFTP subsystem minimal upload: INIT, OPEN, WRITE, CLOSE.
	sftpSess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sftpSess.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	sw, err := sftpSess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	sr, err := sftpSess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	writePkt := func(typ byte, payload []byte) {
		_, _ = sw.Write(sftpPacket(typ, payload))
	}
	readLen := func() (byte, []byte) {
		var lb [4]byte
		if _, err := io.ReadFull(sr, lb[:]); err != nil {
			t.Fatalf("sftp read: %v", err)
		}
		n := binary.BigEndian.Uint32(lb[:])
		buf := make([]byte, n)
		if _, err := io.ReadFull(sr, buf); err != nil {
			t.Fatal(err)
		}
		return buf[0], buf[1:]
	}
	initBody := make([]byte, 4)
	writePkt(sftpInit, initBody)
	typ, _ := readLen()
	if typ != sftpVersion {
		t.Fatalf("sftp version packet = %d", typ)
	}
	var open bytes.Buffer
	_ = binary.Write(&open, binary.BigEndian, uint32(7))
	sftpString(&open, "/tmp/up.sh")
	_ = binary.Write(&open, binary.BigEndian, uint32(0x1a))
	writePkt(sftpOpen, open.Bytes())
	typ, body := readLen()
	if typ != sftpHandle {
		t.Fatalf("sftp open reply = %d", typ)
	}
	handle, _, _ := readSFTPStr(body[4:])
	var wr bytes.Buffer
	_ = binary.Write(&wr, binary.BigEndian, uint32(8))
	sftpString(&wr, handle)
	_ = binary.Write(&wr, binary.BigEndian, uint64(0))
	sftpString(&wr, "echo sftp-ok\n")
	writePkt(sftpWrite, wr.Bytes())
	typ, _ = readLen()
	if typ != sftpStatus {
		t.Fatalf("sftp write reply = %d", typ)
	}
	var cl bytes.Buffer
	_ = binary.Write(&cl, binary.BigEndian, uint32(9))
	sftpString(&cl, handle)
	writePkt(sftpClose, cl.Bytes())
	typ, _ = readLen()
	if typ != sftpStatus {
		t.Fatalf("sftp close reply = %d", typ)
	}
	_ = sw.Close()
	_ = sftpSess.Close()

	evs := waitEvents(t, log, func(evs []servicelog.Event) bool {
		var handshake, uploadSftp, uploadScp, execCommand bool
		for _, ev := range evs {
			if ev.Method == "handshake" && ev.Extra["hassh"] != "" {
				handshake = true
			}
			if ev.Method == "upload" && strings.Contains(ev.Path, "up.sh") && ev.Extra["source"] == "sftp" {
				uploadSftp = true
			}
			if ev.Method == "upload" && strings.Contains(ev.Path, "payload.sh") && ev.Extra["source"] == "scp" {
				uploadScp = true
			}
			if ev.Method == "command" && strings.Contains(ev.Path, "echo hello") {
				execCommand = true
			}
		}
		return handshake && uploadSftp && uploadScp && execCommand
	})
	foundHandshake := false
	for _, ev := range evs {
		if ev.Method == "handshake" && ev.Extra["hassh"] != "" {
			foundHandshake = true
		}
		if ev.Method == "request" && ev.Path == "exec" {
			t.Fatalf("unexpected duplicate exec request event: %+v", ev)
		}
	}
	if !foundHandshake {
		t.Fatal("handshake HASSH event missing")
	}
}
