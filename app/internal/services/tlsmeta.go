package services

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func ja3FromHello(chi *tls.ClientHelloInfo) (string, string) {
	ver := "771"
	ciphers := make([]string, 0, len(chi.CipherSuites))
	for _, c := range chi.CipherSuites {
		if isGREASE(c) {
			continue
		}
		ciphers = append(ciphers, strconv.Itoa(int(c)))
	}
	exts := make([]string, 0, len(chi.Extensions))
	for _, e := range chi.Extensions {
		if isGREASE(e) {
			continue
		}
		exts = append(exts, strconv.Itoa(int(e)))
	}
	curves := make([]string, 0, len(chi.SupportedCurves))
	for _, c := range chi.SupportedCurves {
		if isGREASE(uint16(c)) {
			continue
		}
		curves = append(curves, strconv.Itoa(int(c)))
	}
	points := make([]string, 0, len(chi.SupportedPoints))
	for _, p := range chi.SupportedPoints {
		points = append(points, strconv.Itoa(int(p)))
	}
	str := strings.Join([]string{ver, strings.Join(ciphers, "-"), strings.Join(exts, "-"), strings.Join(curves, "-"), strings.Join(points, "-")}, ",")
	sum := md5.Sum([]byte(str))
	return hex.EncodeToString(sum[:]), str
}

func ja4FromHello(chi *tls.ClientHelloInfo) string {
	maxVer := uint16(0)
	for _, v := range chi.SupportedVersions {
		if v > maxVer {
			maxVer = v
		}
	}
	ver := "12"
	if maxVer >= tls.VersionTLS13 {
		ver = "13"
	}
	sni := "i"
	if chi.ServerName != "" {
		sni = "d"
	}
	ciphers := make([]string, 0, len(chi.CipherSuites))
	for _, c := range chi.CipherSuites {
		if !isGREASE(c) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", c))
		}
	}
	exts := make([]string, 0, len(chi.Extensions))
	for _, e := range chi.Extensions {
		if !isGREASE(e) && e != 0x0000 { // exclude SNI per JA4 convention
			exts = append(exts, fmt.Sprintf("%04x", e))
		}
	}
	alpn := "00"
	if len(chi.SupportedProtos) > 0 && chi.SupportedProtos[0] != "" {
		p := chi.SupportedProtos[0]
		if len(p) == 1 {
			alpn = p + p
		} else {
			alpn = string(p[0]) + string(p[len(p)-1])
		}
	}
	sort.Strings(ciphers)
	sort.Strings(exts)
	ch := sha256.Sum256([]byte(strings.Join(ciphers, "")))
	eh := sha256.Sum256([]byte(strings.Join(exts, "")))
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", ver, sni, len(ciphers), len(exts), alpn,
		hex.EncodeToString(ch[:])[:12], hex.EncodeToString(eh[:])[:12])
}

func tlsHelloExtra(chi *tls.ClientHelloInfo) map[string]string {
	extra := map[string]string{}
	if chi.ServerName != "" {
		extra["tls_sni"] = chi.ServerName
	}
	if len(chi.SupportedProtos) > 0 {
		extra["tls_alpn"] = strings.Join(chi.SupportedProtos, ",")
	}
	vers := make([]string, 0, len(chi.SupportedVersions))
	for _, v := range chi.SupportedVersions {
		vers = append(vers, tlsVersionName(v))
	}
	if len(vers) > 0 {
		extra["tls_client_versions"] = strings.Join(vers, ",")
	}
	ja3, ja3str := ja3FromHello(chi)
	extra["ja3"] = ja3
	extra["ja3_str"] = ja3str
	extra["ja4"] = ja4FromHello(chi)
	return extra
}
