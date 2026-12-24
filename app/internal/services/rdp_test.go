package services

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"ssh-honeypot/internal/servicelog"
)

func TestRDPNegotiationAndLogging(t *testing.T) {
	log, dir := testLog(t)
	handler := RDPHandler(log, t.TempDir())
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		handler(server)
		close(done)
	}()

	cookie := []byte("Cookie: mstshash=administrator\r\n")
	neg := []byte{0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	payload := append([]byte{0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00}, cookie...)
	payload = append(payload, neg...)
	req := make([]byte, 4+len(payload))
	req[0], req[1] = 0x03, 0x00
	binary.BigEndian.PutUint16(req[2:4], uint16(len(req)))
	copy(req[4:], payload)

	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 19)
	if _, err := io.ReadFull(client, resp); err != nil {
		t.Fatalf("read RDP response: %v", err)
	}
	if resp[0] != 0x03 || resp[5] != 0xd0 || binary.LittleEndian.Uint32(resp[15:19]) != 1 {
		t.Fatalf("unexpected RDP response: %x", resp)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RDP handler did not exit")
	}

	evs := readEvents(t, dir, "rdp")
	var connectEv *servicelog.Event
	for i := range evs {
		if evs[i].Method == "connect" {
			connectEv = &evs[i]
			break
		}
	}
	if connectEv == nil {
		t.Fatalf("rdp connect event not logged: %+v", evs)
	}
	if !strings.Contains(connectEv.Extra["requested_names"], "TLS") || connectEv.Extra["selected_protocol"] != "TLS" || connectEv.Extra["username"] != "administrator" {
		t.Fatalf("rdp extra = %+v", connectEv.Extra)
	}
}
