package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenLogAndBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db", "honeypot.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.EnsureSession(Session{SessionID: "sid1", RemoteIP: "1.2.3.4", RemotePort: "5555", Username: "u", AuthMethod: "password", ClientVersion: "v", Persona: "p", StartTimestamp: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.LogLogin(Login{SessionID: "sid1", Username: "u", Password: "p", RemoteIP: "1.2.3.4", RemoteVersion: "v", AuthMethod: "password", Timestamp: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.LogCommand(Command{SessionID: "sid1", Username: "u", RemoteIP: "1.2.3.4", Command: "id", Response: "uid=1000", Timestamp: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.LogArtifacts("sid1", "1.2.3.4", 1, []Artifact{{Type: "url", Value: "http://a.com/x", Context: "wget http://a.com/x"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishSession("sid1", 42); err != nil {
		t.Fatal(err)
	}

	check := func(db *sql.DB) {
		t.Helper()
		var sid, user, ip string
		if err := db.QueryRow("SELECT SessionID, Username, RemoteIP FROM Login").Scan(&sid, &user, &ip); err != nil {
			t.Fatal(err)
		}
		if sid != "sid1" || user != "u" || ip != "1.2.3.4" {
			t.Fatalf("login row = %q %q %q", sid, user, ip)
		}
		var cmd, resp string
		if err := db.QueryRow("SELECT Command, Response FROM Command").Scan(&cmd, &resp); err != nil {
			t.Fatal(err)
		}
		if cmd != "id" || resp != "uid=1000" {
			t.Fatalf("command row = %q %q", cmd, resp)
		}
		var end string
		if err := db.QueryRow("SELECT EndTimestamp FROM Session WHERE SessionID='sid1'").Scan(&end); err != nil {
			t.Fatal(err)
		}
		if end != "42" {
			t.Fatalf("end = %q", end)
		}
		var val string
		if err := db.QueryRow("SELECT Value FROM Artifact WHERE Type='url'").Scan(&val); err != nil {
			t.Fatal(err)
		}
		if val != "http://a.com/x" {
			t.Fatalf("artifact = %q", val)
		}
	}
	check(st.db)

	if err := st.Backup(); err != nil {
		t.Fatal(err)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "db", "honeypot-db-*.db"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("backups = %v, err = %v", backups, err)
	}
	bdb, err := sql.Open("sqlite3", backups[0])
	if err != nil {
		t.Fatal(err)
	}
	defer bdb.Close()
	check(bdb)
}

func TestPruneBackups(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < keepBackups+3; i++ {
		name := filepath.Join(dir, "honeypot-db-"+string(rune('0'+i%10))+string(rune('0'+i/10))+".db")
		if err := os.WriteFile(name, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pruneBackups(dir)
	matches, _ := filepath.Glob(filepath.Join(dir, "honeypot-db-*.db"))
	if len(matches) != keepBackups {
		t.Fatalf("kept %d backups, want %d", len(matches), keepBackups)
	}
}
