package geoip

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func writeGZ(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	if _, err := gz.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAndLookup(t *testing.T) {
	dir := t.TempDir()
	writeGZ(t, filepath.Join(dir, "dbip-country-lite-2026-12.csv.gz"),
		"0.0.0.0,0.255.255.255,ZZ\n1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n2001:db8::,2001:db8::ff,US\n")
	writeGZ(t, filepath.Join(dir, "dbip-asn-lite-2026-12.csv.gz"),
		"1.0.0.0,1.0.0.255,13335,\"Cloudflare, Inc.\"\n1.0.1.0,1.0.3.255,4134,\"Chinanet\"\n")

	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if db == nil {
		t.Fatal("nil db")
	}
	cc, asn, org := db.Lookup("1.0.2.10")
	if cc != "CN" || asn != "4134" || org != "Chinanet" {
		t.Fatalf("lookup = %q %q %q", cc, asn, org)
	}
	cc, asn, org = db.Lookup("0.1.2.3")
	if cc != "" || asn != "" || org != "" {
		t.Fatalf("unmapped lookup = %q %q %q", cc, asn, org)
	}
	cc, _, _ = db.Lookup("1.0.0.5")
	if cc != "AU" {
		t.Fatalf("AU lookup = %q", cc)
	}
}

func TestLoadMissingDirReturnsNil(t *testing.T) {
	db, err := Load(t.TempDir())
	if err != nil || db != nil {
		t.Fatalf("db=%v err=%v", db, err)
	}
}
