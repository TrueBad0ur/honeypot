package sshserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"time"

	"github.com/gliderlabs/ssh"

	"ssh-honeypot/internal/servicelog"
)

const (
	sftpInit          = 1
	sftpVersion       = 2
	sftpOpen          = 3
	sftpClose         = 4
	sftpRead          = 5
	sftpWrite         = 6
	sftpLstat         = 7
	sftpfstat         = 8
	sftpSetstat       = 9
	sftpFsetstat      = 10
	sftpOpendir       = 11
	sftpReaddir       = 12
	sftpRemove        = 13
	sftpMkdir         = 14
	sftpRmdir         = 15
	sftpRealpath      = 16
	sftpStat          = 17
	sftpRename        = 18
	sftpReadlink      = 19
	sftpSymlink       = 20
	sftpStatus        = 101
	sftpHandle        = 102
	sftpData          = 103
	sftpName          = 104
	sftpAttrs         = 105
	sftpExtended      = 200
	sftpStatusOK      = 0
	sftpStatusEOF     = 1
	sftpStatusNoSuch  = 2
	sftpStatusFailure = 4
	sftpStatusUnsup   = 8
)

type sftpUpload struct {
	path string
	data []byte
	max  uint64
}

func sftpString(buf *bytes.Buffer, s string) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(s)))
	buf.WriteString(s)
}

func sftpPacket(typ byte, payload []byte) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(len(payload)+1))
	out.WriteByte(typ)
	out.Write(payload)
	return out.Bytes()
}

func sftpStatusPayload(id uint32, code uint32, msg string) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, id)
	_ = binary.Write(&b, binary.BigEndian, code)
	sftpString(&b, msg)
	sftpString(&b, "")
	return b.Bytes()
}

func readSFTPStr(b []byte) (string, []byte, bool) {
	if len(b) < 4 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	b = b[4:]
	if n < 0 || len(b) < n {
		return "", nil, false
	}
	return string(b[:n]), b[n:], true
}

func (s *Server) handleSFTP(sess ssh.Session) {
	state := s.getSessionState(sess)
	if s.log != nil {
		_ = s.log.Write(servicelog.Event{
			Time:     time.Now().Unix(),
			Service:  "ssh",
			RemoteIP: remoteIP(sess.RemoteAddr()),
			Protocol: "ssh",
			ConnID:   s.connIDFor(sess.RemoteAddr()),
			Method:   "subsystem",
			Path:     "sftp",
			Status:   200,
			Extra: map[string]string{
				"username":   sess.User(),
				"session_id": sess.Context().SessionID(),
			},
		})
	}
	handles := map[string]*sftpUpload{}
	dirHandles := map[string]string{}
	nextHandle := 1
	handleEOF := map[string]bool{}

	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(sess, lenBuf[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 || n > 1<<20 {
			return
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(sess, pkt); err != nil {
			return
		}
		typ := pkt[0]
		body := pkt[1:]
		if typ == sftpInit {
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, uint32(3))
			_, _ = sess.Write(sftpPacket(sftpVersion, b.Bytes()))
			continue
		}
		if len(body) < 4 {
			continue
		}
		id := binary.BigEndian.Uint32(body[:4])
		rest := body[4:]

		switch typ {
		case sftpOpen:
			name, _, ok := readSFTPStr(rest)
			if !ok {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusFailure, "bad request")))
				continue
			}
			h := fmt.Sprintf("h%d", nextHandle)
			nextHandle++
			handles[h] = &sftpUpload{path: name}
			if state != nil {
				handles[h].path = state.ResolvePath(name)
			}
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, id)
			sftpString(&b, h)
			_, _ = sess.Write(sftpPacket(sftpHandle, b.Bytes()))
		case sftpWrite:
			h, r, ok := readSFTPStr(rest)
			if !ok || len(r) < 8 {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusFailure, "bad write")))
				continue
			}
			offset := binary.BigEndian.Uint64(r[:8])
			data, _, ok := readSFTPStr(r[8:])
			if !ok {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusFailure, "bad data")))
				continue
			}
			up := handles[h]
			if up == nil {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusNoSuch, "no handle")))
				continue
			}
			end := offset + uint64(len(data))
			if end > maxUploadCapture {
				end = maxUploadCapture
			}
			if uint64(len(up.data)) < end {
				grown := make([]byte, end)
				copy(grown, up.data)
				up.data = grown
			}
			if offset < uint64(len(up.data)) {
				copy(up.data[offset:], []byte(data))
			}
			up.max = end
			_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusOK, "")))
		case sftpClose:
			h, _, ok := readSFTPStr(rest)
			if !ok {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusFailure, "bad close")))
				continue
			}
			if up := handles[h]; up != nil {
				data := up.data
				if up.max < uint64(len(data)) {
					data = data[:up.max]
				}
				sum := sha256.Sum256(data)
				preview := data
				if len(preview) > 2048 {
					preview = preview[:2048]
				}
				s.logUploadData(sess, up.path, "sftp", int64(len(data)), hex.EncodeToString(sum[:]), data, preview, "")
				delete(handles, h)
			}
			delete(dirHandles, h)
			_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusOK, "")))
		case sftpRead:
			h, r, ok := readSFTPStr(rest)
			if !ok || len(r) < 12 {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusFailure, "bad read")))
				continue
			}
			offset := binary.BigEndian.Uint64(r[:8])
			length := binary.BigEndian.Uint32(r[8:12])
			if length > 32768 {
				length = 32768
			}
			var data []byte
			if up := handles[h]; up != nil && offset < uint64(len(up.data)) {
				end := offset + uint64(length)
				if end > uint64(len(up.data)) {
					end = uint64(len(up.data))
				}
				data = up.data[offset:end]
			} else if state != nil {
				name, _, _ := readSFTPStr(rest)
				_ = name
				// No upload handle: serve empty read (payloads are simulated).
				data = nil
			}
			if len(data) == 0 {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusEOF, "EOF")))
				continue
			}
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, id)
			sftpString(&b, string(data))
			_, _ = sess.Write(sftpPacket(sftpData, b.Bytes()))
		case sftpOpendir:
			name, _, _ := readSFTPStr(rest)
			h := fmt.Sprintf("d%d", nextHandle)
			nextHandle++
			dirHandles[h] = name
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, id)
			sftpString(&b, h)
			_, _ = sess.Write(sftpPacket(sftpHandle, b.Bytes()))
		case sftpReaddir:
			h, _, _ := readSFTPStr(rest)
			if handleEOF[h] {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusEOF, "EOF")))
				continue
			}
			handleEOF[h] = true
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, id)
			entries := []string{".", ".."}
			if state != nil {
				if dir, ok := dirHandles[h]; ok {
					entries = append(entries, state.CustomDirEntries(state.ResolvePath(dir))...)
				}
			}
			_ = binary.Write(&b, binary.BigEndian, uint32(len(entries)))
			for _, e := range entries {
				sftpString(&b, e)
				sftpString(&b, e)
				_ = binary.Write(&b, binary.BigEndian, uint32(0)) // no attrs flags
			}
			_, _ = sess.Write(sftpPacket(sftpName, b.Bytes()))
		case sftpStat, sftpLstat:
			name, _, _ := readSFTPStr(rest)
			abs := name
			if state != nil {
				abs = state.ResolvePath(name)
			}
			var size uint64
			ok := abs == "/" || abs == "." || abs == ".."
			if state != nil {
				if data, found := state.ReadFile(name); found {
					size = uint64(len(data))
					ok = true
				}
			}
			if !ok {
				_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusNoSuch, "no such file")))
				continue
			}
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, id)
			_ = binary.Write(&b, binary.BigEndian, uint32(1)) // ATTR_SIZE
			_ = binary.Write(&b, binary.BigEndian, size)
			_, _ = sess.Write(sftpPacket(sftpAttrs, b.Bytes()))
		case sftpRealpath:
			name, _, _ := readSFTPStr(rest)
			if name == "" || name == "." {
				name = "/"
			} else if state != nil {
				name = state.ResolvePath(name)
			}
			if !path.IsAbs(name) {
				name = "/" + name
			}
			var b bytes.Buffer
			_ = binary.Write(&b, binary.BigEndian, id)
			_ = binary.Write(&b, binary.BigEndian, uint32(1))
			sftpString(&b, name)
			sftpString(&b, name)
			_ = binary.Write(&b, binary.BigEndian, uint32(0))
			_, _ = sess.Write(sftpPacket(sftpName, b.Bytes()))
		case sftpRemove, sftpMkdir, sftpRmdir, sftpRename, sftpSetstat, sftpFsetstat, sftpSymlink, sftpReadlink:
			if state != nil {
				if typ == sftpMkdir {
					if name, _, ok := readSFTPStr(rest); ok {
						state.Dirs[state.ResolvePath(name)] = true
					}
				} else if typ == sftpRemove {
					if name, _, ok := readSFTPStr(rest); ok {
						delete(state.Files, state.ResolvePath(name))
					}
				}
			}
			_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusOK, "")))
		case sftpExtended:
			_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusUnsup, "unsupported")))
		default:
			_, _ = sess.Write(sftpPacket(sftpStatus, sftpStatusPayload(id, sftpStatusUnsup, "unsupported")))
		}
	}
}
