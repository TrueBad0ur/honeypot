package store

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const (
	backupThresholdBytes = 15 * 1024 * 1024 // 15 MB
	backupInterval       = 60 * time.Second
	checkpointInterval   = 5 * time.Minute
	keepBackups          = 10
)

type Store struct {
	db   *sql.DB
	path string
}

type Login struct {
	SessionID            string
	Username             string
	Password             string
	RemoteIP             string
	RemoteVersion        string
	AuthMethod           string
	PublicKey            string
	PublicKeyFingerprint string
	Timestamp            int64
}

type Command struct {
	SessionID string
	Username  string
	RemoteIP  string
	Command   string
	Response  string
	Timestamp int64
}

type Session struct {
	SessionID      string
	RemoteIP       string
	RemotePort     string
	Username       string
	AuthMethod     string
	ClientVersion  string
	Persona        string
	StartTimestamp int64
	EndTimestamp   int64
}

type Artifact struct {
	Type    string
	Value   string
	Context string
}

// Open opens the SQLite database and applies the schema.
// MaxOpenConns(1) serializes all access, so concurrent session handlers
// never write to SQLite at the same time.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	db, err := sql.Open("sqlite3", path+"?_busy_timeout=10000&_journal_mode=WAL")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout=10000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("pragma busy_timeout: %w", err)
	}
	schema := `
	CREATE TABLE IF NOT EXISTS Login (
		LoginID INTEGER PRIMARY KEY AUTOINCREMENT,
		SessionID            TEXT,
		Username             TEXT,
		Password             TEXT,
		RemoteIP             TEXT,
		RemoteVersion        TEXT,
		AuthMethod           TEXT,
		PublicKey            TEXT,
		PublicKeyFingerprint TEXT,
		Timestamp            TEXT
	);
	CREATE TABLE IF NOT EXISTS Command (
		CommandID INTEGER PRIMARY KEY AUTOINCREMENT,
		SessionID TEXT,
		Username  TEXT,
		RemoteIP  TEXT,
		Command   TEXT,
		Response  TEXT,
		Timestamp TEXT
	);
	CREATE TABLE IF NOT EXISTS Session (
		SessionID      TEXT PRIMARY KEY,
		RemoteIP       TEXT,
		RemotePort     TEXT,
		Username       TEXT,
		AuthMethod     TEXT,
		ClientVersion  TEXT,
		Persona        TEXT,
		StartTimestamp TEXT,
		EndTimestamp   TEXT
	);
	CREATE TABLE IF NOT EXISTS Artifact (
		ArtifactID INTEGER PRIMARY KEY AUTOINCREMENT,
		SessionID  TEXT,
		RemoteIP   TEXT,
		Type       TEXT,
		Value      TEXT,
		Context    TEXT,
		Timestamp  TEXT,
		UNIQUE(SessionID, Type, Value)
	);
	`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	// Migrate databases created by older versions.
	for _, stmt := range []string{
		"ALTER TABLE Command ADD COLUMN Response TEXT",
		"ALTER TABLE Command ADD COLUMN SessionID TEXT",
		"ALTER TABLE Login ADD COLUMN SessionID TEXT",
		"ALTER TABLE Login ADD COLUMN AuthMethod TEXT",
		"ALTER TABLE Login ADD COLUMN PublicKey TEXT",
		"ALTER TABLE Login ADD COLUMN PublicKeyFingerprint TEXT",
	} {
		_, _ = db.Exec(stmt) // duplicate column errors are expected
	}
	return &Store{db: db, path: path}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) LogLogin(l Login) error {
	_, err := s.db.Exec(
		"INSERT INTO Login(SessionID, Username, Password, RemoteIP, RemoteVersion, AuthMethod, PublicKey, PublicKeyFingerprint, Timestamp) VALUES(?,?,?,?,?,?,?,?,?)",
		l.SessionID, l.Username, l.Password, l.RemoteIP, l.RemoteVersion, l.AuthMethod, l.PublicKey, l.PublicKeyFingerprint, l.Timestamp)
	return err
}

func (s *Store) LogCommand(c Command) error {
	_, err := s.db.Exec(
		"INSERT INTO Command(SessionID, Username, RemoteIP, Command, Response, Timestamp) VALUES(?,?,?,?,?,?)",
		c.SessionID, c.Username, c.RemoteIP, c.Command, c.Response, c.Timestamp)
	return err
}

// EnsureSession inserts a session row if it does not exist yet.
func (s *Store) EnsureSession(sess Session) error {
	_, err := s.db.Exec(
		"INSERT OR IGNORE INTO Session(SessionID, RemoteIP, RemotePort, Username, AuthMethod, ClientVersion, Persona, StartTimestamp) VALUES(?,?,?,?,?,?,?,?)",
		sess.SessionID, sess.RemoteIP, sess.RemotePort, sess.Username, sess.AuthMethod, sess.ClientVersion, sess.Persona, sess.StartTimestamp)
	return err
}

func (s *Store) FinishSession(sessionID string, ts int64) error {
	_, err := s.db.Exec("UPDATE Session SET EndTimestamp = ? WHERE SessionID = ?", ts, sessionID)
	return err
}

func (s *Store) LogArtifacts(sessionID, remoteIP string, ts int64, arts []Artifact) error {
	if len(arts) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, a := range arts {
		if _, err := tx.Exec(
			"INSERT OR IGNORE INTO Artifact(SessionID, RemoteIP, Type, Value, Context, Timestamp) VALUES(?,?,?,?,?,?)",
			sessionID, remoteIP, a.Type, a.Value, a.Context, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RunMaintenance starts periodic WAL checkpointing and size-based backups.
// It returns when ctx is cancelled.
func (s *Store) RunMaintenance(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.checkpointLoop(ctx)
	}()
	s.backupLoop(ctx)
	<-done
}

func (s *Store) checkpointLoop(ctx context.Context) {
	tick := time.NewTicker(checkpointInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				log.Println("WAL checkpoint:", err)
			}
		}
	}
}

func (s *Store) backupLoop(ctx context.Context) {
	tick := time.NewTicker(backupInterval)
	defer tick.Stop()
	lastBackupSize := dbFileSize(s.path)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			current := dbFileSize(s.path)
			if current < lastBackupSize+backupThresholdBytes {
				continue
			}
			if err := s.Backup(); err != nil {
				log.Println("Backup failed:", err)
				continue
			}
			lastBackupSize = current
		}
	}
}

// Backup writes a consistent copy of the database next to it and prunes old backups.
func (s *Store) Backup() error {
	dir := filepath.Dir(s.path)
	name := "honeypot-db-" + strconv.FormatInt(time.Now().Unix(), 10) + ".db"
	dest := filepath.Join(dir, name)
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	// VACUUM INTO produces a consistent copy (SQLite 3.27+).
	escaped := strings.ReplaceAll(absDest, "'", "''")
	if _, err := s.db.Exec("VACUUM INTO '" + escaped + "'"); err != nil {
		if copyErr := copyFile(s.path, dest); copyErr != nil {
			return fmt.Errorf("vacuum: %v; copy: %w", err, copyErr)
		}
		log.Println("Backup written (copy):", dest)
	} else {
		log.Println("Backup written:", dest)
	}
	pruneBackups(dir)
	return nil
}

// pruneBackups keeps the newest keepBackups files matching honeypot-db-*.db.
func pruneBackups(dir string) {
	matches, err := filepath.Glob(filepath.Join(dir, "honeypot-db-*.db"))
	if err != nil || len(matches) <= keepBackups {
		return
	}
	sort.Strings(matches)
	for _, old := range matches[:len(matches)-keepBackups] {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if err := os.Remove(old + suffix); err != nil && !os.IsNotExist(err) {
				log.Println("Remove old backup:", err)
			}
		}
	}
}

// dbFileSize returns total size of main DB file + WAL file if present.
func dbFileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	size := info.Size()
	if infoWAL, err := os.Stat(path + "-wal"); err == nil {
		size += infoWAL.Size()
	}
	return size
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if inWAL, err := os.Open(src + "-wal"); err == nil {
		defer inWAL.Close()
		if outWAL, err := os.Create(dst + "-wal"); err == nil {
			_, _ = io.Copy(outWAL, inWAL)
			outWAL.Close()
		}
	}
	return nil
}
