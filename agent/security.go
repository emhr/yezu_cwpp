package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"time"

	"github.com/emhr/yezu_cwpp/wire"
)

const journalPath = "/run/yezu-ssh/logins.json"

var sshPattern = regexp.MustCompile(`^(Accepted|Failed) [^ ]+ for (?:invalid user )?([^ ]{1,64}) from ([^ ]+) port [0-9]+`)

func parseLogins(r io.Reader) ([]*wire.Login, error) {
	d := json.NewDecoder(r)
	rows := []*wire.Login{}
	for {
		var entry struct {
			Message   string `json:"MESSAGE"`
			Timestamp string `json:"__REALTIME_TIMESTAMP"`
		}
		err := d.Decode(&entry)
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return nil, err
		}
		m := sshPattern.FindStringSubmatch(entry.Message)
		t, err := strconv.ParseInt(entry.Timestamp, 10, 64)
		if len(m) != 4 || err != nil || net.ParseIP(m[3]) == nil {
			continue
		}
		rows = append(rows, &wire.Login{Micros: t, Account: m[2], Ip: net.ParseIP(m[3]).String(), Accepted: m[1] == "Accepted"})
	}
}

// Only the separate journal reader runs this mode. It has no Agent credentials.
func exportSSH() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, "journalctl", "--quiet", "--no-pager", "-u", "ssh.service", "-u", "sshd.service", "--since", "5 minutes ago", "-n", "2000", "-o", "json", "--output-fields=MESSAGE").Output()
	if e != nil {
		return e
	}
	rows, e := parseLogins(bytes.NewReader(out))
	if e != nil {
		return e
	}
	b, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	if e = os.WriteFile(journalPath+".tmp", b, 0640); e != nil {
		return e
	}
	return os.Rename(journalPath+".tmp", journalPath)
}
func digest(path string) (string, error) {
	f, e := os.Open(path)
	if os.IsNotExist(e) {
		return "missing", nil
	}
	if e != nil {
		return "", e
	}
	defer f.Close()
	hash := sha256.New()
	if _, e = io.Copy(hash, f); e != nil {
		return "", e
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
func securitySample(id string) *wire.SecurityReport {
	v := &wire.SecurityReport{Id: id, Files: map[string]string{}}
	for _, path := range []string{"/etc/passwd", "/etc/group", "/etc/hosts", "/etc/ssh/sshd_config"} {
		sum, e := digest(path)
		if e != nil {
			v.Warning += "文件读取失败 " + path + " "
			continue
		}
		v.Files[path] = sum
	}
	if os.Getenv("YEZU_DOCKER_SECURITY") == "1" {
		loadDocker(v)
	}
	info, e := os.Stat(journalPath)
	if e != nil || time.Since(info.ModTime()) > 100*time.Second {
		v.Warning += "SSH 快照不可用"
		return v
	}
	b, e := os.ReadFile(journalPath)
	if e != nil || json.Unmarshal(b, &v.Logins) != nil {
		v.Warning += "SSH 快照读取失败"
		v.Logins = nil
	}
	return v
}
func securityLoop(ctx context.Context, c wire.AgentClient, id string) {
	for {
		report := securitySample(id)
		call, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := c.Security(call, report)
		cancel()
		if err != nil {
			log.Print("security: ", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}
