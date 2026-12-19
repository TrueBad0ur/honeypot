package geoip

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type countryRange struct {
	start uint32
	end   uint32
	code  string
}

type asnRange struct {
	start  uint32
	end    uint32
	asn    string
	orgIdx uint32
}

// DB is an offline IPv4 GeoIP/ASN database loaded from DB-IP Lite CSV files.
type DB struct {
	countries []countryRange
	asns      []asnRange
	orgs      []string
}

// Load reads *country*.csv[.gz] and *asn*.csv[.gz] files from dir.
// Returns (nil, nil) when no database files exist in dir.
func Load(dir string) (*DB, error) {
	countryFile, asnFile := findFiles(dir)
	if countryFile == "" && asnFile == "" {
		return nil, nil
	}
	db := &DB{}
	if countryFile != "" {
		if err := db.loadCountries(countryFile); err != nil {
			return nil, fmt.Errorf("load %s: %w", filepath.Base(countryFile), err)
		}
	}
	if asnFile != "" {
		if err := db.loadASN(asnFile); err != nil {
			return nil, fmt.Errorf("load %s: %w", filepath.Base(asnFile), err)
		}
	}
	return db, nil
}

func findFiles(dir string) (country, asn string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !(strings.HasSuffix(name, ".csv") || strings.HasSuffix(name, ".csv.gz")) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if strings.Contains(name, "country") && country == "" {
			country = path
		} else if strings.Contains(name, "asn") && asn == "" {
			asn = path
		}
	}
	return country, asn
}

func openCSV(path string) (io.Closer, *csv.Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	var r io.Reader = f
	var gz *gzip.Reader
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err = gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		r = gz
	}
	closer := io.Closer(f)
	if gz != nil {
		closer = multiCloser{f, gz}
	}
	cr := csv.NewReader(bufio.NewReaderSize(r, 1<<20))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.ReuseRecord = true
	return closer, cr, nil
}

type multiCloser struct {
	a, b io.Closer
}

func (m multiCloser) Close() error {
	_ = m.b.Close()
	return m.a.Close()
}

func parseIPv4Range(startS, endS string) (uint32, uint32, bool) {
	start, ok1 := parseIPv4(startS)
	end, ok2 := parseIPv4(endS)
	if !ok1 || !ok2 || start > end {
		return 0, 0, false
	}
	return start, end, true
}

func parseIPv4(s string) (uint32, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return 0, false
	}
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3]), true
}

func (db *DB) loadCountries(path string) error {
	closer, cr, err := openCSV(path)
	if err != nil {
		return err
	}
	defer closer.Close()

	intern := make(map[string]string)
	internStr := func(s string) string {
		if v, ok := intern[s]; ok {
			return v
		}
		intern[s] = s
		return s
	}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 3 {
			continue
		}
		// IPv4 rows only; IPv6 rows contain ':'.
		if strings.Contains(rec[0], ":") || strings.Contains(rec[1], ":") {
			continue
		}
		start, end, ok := parseIPv4Range(rec[0], rec[1])
		if !ok {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(rec[2]))
		if code == "" || code == "ZZ" {
			continue
		}
		db.countries = append(db.countries, countryRange{start: start, end: end, code: internStr(code)})
	}
	sort.Slice(db.countries, func(i, j int) bool { return db.countries[i].start < db.countries[j].start })
	return nil
}

func (db *DB) loadASN(path string) error {
	closer, cr, err := openCSV(path)
	if err != nil {
		return err
	}
	defer closer.Close()

	orgIdx := make(map[string]uint32)
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 4 {
			continue
		}
		if strings.Contains(rec[0], ":") || strings.Contains(rec[1], ":") {
			continue
		}
		start, end, ok := parseIPv4Range(rec[0], rec[1])
		if !ok {
			continue
		}
		asn := strings.TrimSpace(rec[2])
		if _, err := strconv.Atoi(asn); err != nil {
			continue
		}
		org := strings.TrimSpace(rec[3])
		idx, ok := orgIdx[org]
		if !ok {
			idx = uint32(len(db.orgs))
			orgIdx[org] = idx
			db.orgs = append(db.orgs, org)
		}
		db.asns = append(db.asns, asnRange{start: start, end: end, asn: asn, orgIdx: idx})
	}
	sort.Slice(db.asns, func(i, j int) bool { return db.asns[i].start < db.asns[j].start })
	return nil
}

// Lookup returns country code, ASN number and AS organization for IPv4 addresses.
func (db *DB) Lookup(ipStr string) (country, asn, org string) {
	if db == nil {
		return "", "", ""
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", "", ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", "", ""
	}
	v := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])

	if len(db.countries) > 0 {
		i := sort.Search(len(db.countries), func(i int) bool { return db.countries[i].start > v }) - 1
		if i >= 0 && v <= db.countries[i].end {
			country = db.countries[i].code
		}
	}
	if len(db.asns) > 0 {
		i := sort.Search(len(db.asns), func(i int) bool { return db.asns[i].start > v }) - 1
		if i >= 0 && v <= db.asns[i].end {
			asn = db.asns[i].asn
			org = db.orgs[db.asns[i].orgIdx]
		}
	}
	return country, asn, org
}
