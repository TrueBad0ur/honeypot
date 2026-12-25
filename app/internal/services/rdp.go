package services

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"ssh-honeypot/internal/loot"
	"ssh-honeypot/internal/servicelog"
	"ssh-honeypot/internal/tlsutil"
)

func rdpProtocolNames(mask uint32) string {
	names := make([]string, 0, 5)
	if mask&0x1 != 0 {
		names = append(names, "TLS")
	}
	if mask&0x2 != 0 {
		names = append(names, "HYBRID")
	}
	if mask&0x4 != 0 {
		names = append(names, "RDSTLS")
	}
	if mask&0x8 != 0 {
		names = append(names, "HYBRID_EX")
	}
	if len(names) == 0 {
		return "RDP"
	}
	return strings.Join(names, "|")
}

func rdpProtocolName(v uint32) string {
	switch v {
	case 0:
		return "RDP"
	case 1:
		return "TLS"
	case 2:
		return "HYBRID"
	case 4:
		return "RDSTLS"
	case 8:
		return "HYBRID_EX"
	}
	return "UNKNOWN"
}

// RDPHandler emulates the initial RDP X.224 negotiation and (when selected)
// accepts a TLS handshake so scanners and brute-force tools see a real RDP
// surface. Credentials and post-TLS payload previews are recorded in rdp.jsonl.
func RDPHandler(log *servicelog.Log, certDir string) func(net.Conn) {
	var cert tls.Certificate
	if certDir != "" {
		if c, err := tlsutil.LoadOrCreate(certDir, "rdp"); err == nil {
			cert = c
		}
	}
	return func(conn net.Conn) {
		defer conn.Close()
		ip := splitAddr(conn.RemoteAddr().String())
		sid := "rdp-" + randomConnID()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		header := make([]byte, 4)
		n, err := io.ReadFull(conn, header)
		if err != nil {
			if n > 0 {
				writeLog(log, servicelog.Event{
					Time:     time.Now().Unix(),
					Service:  "rdp",
					RemoteIP: ip,
					Protocol: "rdp",
					ConnID:   sid,
					Method:   "probe",
					Path:     "short",
					Status:   400,
					Body:     hex.EncodeToString(header[:n]),
					Extra:    map[string]string{"session_id": sid, "reason": "short_tpkt"},
				})
			}
			return
		}
		if header[0] != 0x03 || header[1] != 0x00 {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			rest := make([]byte, 512)
			m, _ := conn.Read(rest)
			raw := append(append([]byte{}, header...), rest[:m]...)
			writeLog(log, servicelog.Event{
				Time:      time.Now().Unix(),
				Service:   "rdp",
				RemoteIP:  ip,
				Protocol:  "rdp",
				ConnID:    sid,
				Method:    "probe",
				Path:      "raw",
				Status:    400,
				Body:      truncatePreview(string(raw), 1024),
				Artifacts: loot.Extract(string(raw)),
				Extra:     map[string]string{"session_id": sid, "reason": "not_tpkt", "raw_hex": truncatePreview(hex.EncodeToString(raw), 1024)},
			})
			return
		}
		tpktLen := int(binary.BigEndian.Uint16(header[2:4]))
		if tpktLen < 7 || tpktLen > 8192 {
			writeLog(log, servicelog.Event{
				Time:     time.Now().Unix(),
				Service:  "rdp",
				RemoteIP: ip,
				Protocol: "rdp",
				ConnID:   sid,
				Method:   "probe",
				Path:     "malformed",
				Status:   400,
				Extra:    map[string]string{"session_id": sid, "tpkt_len": strconv.Itoa(tpktLen), "reason": "bad_tpkt_len"},
			})
			return
		}
		payload := make([]byte, tpktLen-4)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		cookie := ""
		if i := bytes.Index(payload, []byte("Cookie:")); i >= 0 {
			cookie = string(payload[i+len("Cookie:"):])
			if j := strings.IndexAny(cookie, "\r\n\x00"); j >= 0 {
				cookie = cookie[:j]
			}
			cookie = strings.TrimSpace(cookie)
		} else if i := bytes.Index(payload, []byte("mstshash=")); i >= 0 {
			cookie = string(payload[i:])
			if j := strings.IndexAny(cookie, "\r\n\x00"); j >= 0 {
				cookie = cookie[:j]
			}
		}
		requested := uint32(0)
		hasNeg := false
		if i := bytes.Index(payload, []byte{0x01, 0x00, 0x08, 0x00}); i >= 0 && i+8 <= len(payload) {
			hasNeg = true
			requested = binary.LittleEndian.Uint32(payload[i+4 : i+8])
		}
		selected := uint32(0)
		if hasNeg {
			switch {
			case requested&0x1 != 0:
				selected = 1
			case requested&0x2 != 0:
				selected = 2
			case requested&0x4 != 0:
				selected = 4
			case requested&0x8 != 0:
				selected = 8
			default:
				selected = 0
			}
		}
		var resp []byte
		if hasNeg {
			resp = []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00,
				byte(selected), byte(selected >> 8), byte(selected >> 16), byte(selected >> 24)}
		} else {
			resp = []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}
		}
		extra := map[string]string{
			"session_id":         sid,
			"tpkt_len":           strconv.Itoa(tpktLen),
			"has_negotiation":    strconv.FormatBool(hasNeg),
			"requested_protocol": fmt.Sprintf("0x%x", requested),
			"requested_names":    rdpProtocolNames(requested),
			"selected_protocol":  rdpProtocolName(selected),
			"selected_hex":       fmt.Sprintf("0x%x", selected),
		}
		if cookie != "" {
			extra["cookie"] = truncatePreview(cookie, 256)
			if strings.HasPrefix(cookie, "mstshash=") {
				extra["username"] = truncatePreview(strings.TrimPrefix(cookie, "mstshash="), 128)
			}
		}
		writeLog(log, servicelog.Event{
			Time:      time.Now().Unix(),
			Service:   "rdp",
			RemoteIP:  ip,
			Protocol:  "rdp",
			ConnID:    sid,
			Method:    "connect",
			Path:      "x224",
			Status:    200,
			Body:      truncatePreview(fmt.Sprintf("requested=%s payload=%s", rdpProtocolNames(requested), hex.EncodeToString(payload)), 2048),
			Response:  hex.EncodeToString(resp),
			Artifacts: loot.Extract(cookie + " " + hex.EncodeToString(payload)),
			Extra:     extra,
		})
		if _, err := conn.Write(resp); err != nil {
			return
		}
		if selected != 0 && len(cert.Certificate) > 0 {
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if err := tlsConn.Handshake(); err != nil {
				writeLog(log, servicelog.Event{
					Time:     time.Now().Unix(),
					Service:  "rdp",
					RemoteIP: ip,
					Protocol: "rdp",
					ConnID:   sid,
					Method:   "tls",
					Path:     "handshake",
					Status:   400,
					Extra:    map[string]string{"session_id": sid, "error": truncatePreview(err.Error(), 256)},
				})
				return
			}
			cs := tlsConn.ConnectionState()
			writeLog(log, servicelog.Event{
				Time:     time.Now().Unix(),
				Service:  "rdp",
				RemoteIP: ip,
				Protocol: "rdp",
				ConnID:   sid,
				Method:   "tls",
				Path:     "handshake",
				Status:   200,
				Extra: map[string]string{
					"session_id":  sid,
					"tls_version": tlsVersionName(cs.Version),
					"tls_cipher":  tls.CipherSuiteName(cs.CipherSuite),
					"sni":         cs.ServerName,
				},
			})
			_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 4096)
			m, _ := tlsConn.Read(buf)
			if m > 0 {
				post := buf[:m]
				writeLog(log, servicelog.Event{
					Time:      time.Now().Unix(),
					Service:   "rdp",
					RemoteIP:  ip,
					Protocol:  "rdp",
					ConnID:    sid,
					Method:    "data",
					Path:      "post-tls",
					Status:    200,
					Body:      truncatePreview(string(post), 1024),
					Artifacts: loot.Extract(string(post)),
					Extra:     map[string]string{"session_id": sid, "bytes": strconv.Itoa(m), "hex": truncatePreview(hex.EncodeToString(post), 2048)},
				})
			}
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		m, _ := conn.Read(buf)
		if m > 0 {
			writeLog(log, servicelog.Event{
				Time:      time.Now().Unix(),
				Service:   "rdp",
				RemoteIP:  ip,
				Protocol:  "rdp",
				ConnID:    sid,
				Method:    "mcs",
				Path:      "connect-initial",
				Status:    200,
				Body:      truncatePreview(string(buf[:m]), 1024),
				Artifacts: loot.Extract(string(buf[:m])),
				Extra:     map[string]string{"session_id": sid, "bytes": strconv.Itoa(m), "hex": truncatePreview(hex.EncodeToString(buf[:m]), 2048)},
			})
		}
	}
}

func rdwebResponse(p string) (string, string, bool) {
	low := strings.ToLower(p)
	if !strings.HasPrefix(low, "/rdweb") && low != "/rpc/rpcproxy.dll" && !strings.HasPrefix(low, "/rpc/") {
		return "", "", false
	}
	switch {
	case low == "/rdweb" || low == "/rdweb/" || strings.HasSuffix(low, "login.aspx") || strings.HasSuffix(low, "default.aspx") || strings.Contains(low, "/rdweb/pages/"):
		page := `<!DOCTYPE html><html><head><title>RD Web Access</title></head><body><h1>Remote Desktop Services</h1><h2>RD Web Access</h2><form method="post" action="/RDWeb/Pages/en-US/login.aspx"><label>Domain\user name <input name="DomainUserName" value="CORP\administrator"></label><label>Password <input type="password" name="UserPass"></label><input type="hidden" name="WorkSpaceID" value="RDWeb"><button>Sign in</button></form><p>Remote Desktop Web Access is enabled. Default collection: Desktops and Apps.</p><!-- ops: a7f3c9e21b6d48f0c5a2e9b7d4f1a8c3 --></body></html>`
		return page, "text/html; charset=utf-8", true
	case strings.HasPrefix(low, "/rdweb/feed") || strings.HasSuffix(low, "webfeed.aspx"):
		return `<?xml version="1.0" encoding="utf-8"?><Feed xmlns="http://schemas.microsoft.com/ts/2008/09/tsrss"><Title>RD Web Feed</Title><Resources><Resource><Title>prod-desktop</Title><Type>Microsoft.RemoteDesktop</Type><Host>rdp.prod.local</Host></Resource><Resource><Title>astra-console</Title><Type>Microsoft.RemoteDesktop</Type><Host>rdp.prod.local</Host></Resource></Resources></Feed>`, "application/xml; charset=utf-8", true
	case strings.Contains(low, "rpcproxy.dll") || strings.HasPrefix(low, "/rpc/"):
		return "", "application/octet-stream", true
	case strings.HasPrefix(low, "/rdweb/webclient"):
		return `<!DOCTYPE html><html><head><title>RD Web Client</title></head><body><h1>Remote Desktop Web Client</h1><p>Workspace: prod-rdweb. Loaded assets: /RDWeb/WebClient/rdweb.js</p></body></html>`, "text/html; charset=utf-8", true
	}
	return "", "text/html; charset=utf-8", true
}
