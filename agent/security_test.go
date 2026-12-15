package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJournal(t *testing.T) {
	rows, e := parseLogins(strings.NewReader(`{"MESSAGE":"Accepted publickey for alice from 192.0.2.1 port 222 ssh2","__REALTIME_TIMESTAMP":"42"}
{"MESSAGE":"Failed password for invalid user demo from ::1 port 333 ssh2","__REALTIME_TIMESTAMP":"43"}
{"MESSAGE":"unrelated","__REALTIME_TIMESTAMP":"44"}`))
	if e != nil || len(rows) != 2 || !rows[0].Accepted || rows[1].Accepted || rows[1].Account != "demo" {
		t.Fatal(rows, e)
	}
}
func TestFileDigest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sample")
	if h, e := digest(p); h != "missing" || e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte("demo"), 0600); e != nil {
		t.Fatal(e)
	}
	if h, e := digest(p); len(h) != 64 || e != nil {
		t.Fatal(e)
	}
}
