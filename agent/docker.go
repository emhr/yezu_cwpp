package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/emhr/yezu_cwpp/wire"
	"log"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
)

const dockerPath = "/run/yezu-inventory/security.json"

type dockerConfig struct {
	Name         string
	Privileged   bool
	PID, Network string
	Caps         []string
	Mounts       []struct {
		Source string
		RW     bool
	}
}

// Explicitly select fields. Never serialize Config.Env or process arguments.
const inspectFields = `{"Name":{{json .Name}},"Privileged":{{.HostConfig.Privileged}},"PID":{{json .HostConfig.PidMode}},"Network":{{json .HostConfig.NetworkMode}},"Caps":{{json .HostConfig.CapAdd}},"Mounts":{{json .Mounts}}}`

func inspectRisk(id string, c dockerConfig, comm string) []*wire.Finding {
	var out []*wire.Finding
	seen := map[string]bool{}
	add := func(rule, proc string) {
		if seen[rule+proc] {
			return
		}
		seen[rule+proc] = true
		out = append(out, &wire.Finding{Container: id, Name: strings.TrimPrefix(c.Name, "/"), Rule: rule, Process: proc})
	}
	if c.Privileged {
		add("privileged", "")
	}
	if c.PID == "host" {
		add("hostPID", "")
	}
	if c.Network == "host" {
		add("hostNetwork", "")
	}
	for _, cap := range c.Caps {
		switch strings.TrimPrefix(strings.ToUpper(cap), "CAP_") {
		case "SYS_ADMIN", "ALL":
			add("adminCap", "")
		}
	}
	for _, m := range c.Mounts {
		path := path.Clean(m.Source)
		if path == "/run/docker.sock" || path == "/var/run/docker.sock" {
			add("dockerSocket", "")
		}
		if m.RW && (path == "/" || path == "/etc" || path == "/proc" || path == "/sys" || path == "/run" || path == "/var/run") {
			add("hostWrite", "")
		}
	}
	for _, line := range strings.Split(comm, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		n := strings.ToLower(fields[1])
		switch n {
		case "cdk", "xmrig", "kdevtmpfsi":
			add("process", n)
		}
	}
	return out
}
func dockerScan(ctx context.Context) (*wire.DockerScan, error) {
	run := func(args ...string) (string, error) {
		b, e := exec.CommandContext(ctx, "docker", args...).Output()
		if e != nil {
			return "", fmt.Errorf("docker %s: %w", args[0], e)
		}
		return string(b), nil
	}
	ids, e := run("ps", "--no-trunc", "-q")
	if e != nil {
		return nil, e
	}
	s := &wire.DockerScan{}
	for _, id := range strings.Fields(ids) {
		raw, e := run("inspect", "--type", "container", "--format", inspectFields, id)
		if e != nil {
			return nil, e
		}
		var c dockerConfig
		if e = json.Unmarshal([]byte(raw), &c); e != nil {
			return nil, e
		}
		names, e := run("top", id, "-eo", "pid,comm")
		if e != nil {
			return nil, e
		}
		s.Findings = append(s.Findings, inspectRisk(id, c, names)...)
		s.Running++
	}
	now := time.Now()
	args := []string{"events", "--since", strconv.FormatInt(now.Unix()-180, 10), "--until", strconv.FormatInt(now.Unix(), 10), "--filter", "type=container", "--format", "{{.TimeNano}}\t{{.Actor.ID}}\t{{.Actor.Attributes.name}}\t{{.Action}}"}
	for _, act := range []string{"create", "start", "die", "destroy", "restart", "oom"} {
		args = append(args, "--filter", "event="+act)
	}
	raw, e := run(args...)
	if e != nil {
		return nil, e
	}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 {
			return nil, fmt.Errorf("unexpected Docker event")
		}
		n, e := strconv.ParseInt(f[0], 10, 64)
		if e != nil {
			return nil, e
		}
		s.Actions = append(s.Actions, &wire.Lifecycle{Nanos: n, Container: f[1], Name: f[2], Action: f[3]})
	}
	s.Sampled = now.UnixMilli()
	return s, nil
}
func exportDocker() {
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	scan, e := dockerScan(ctx)
	if e != nil {
		log.Fatal(e)
	}
	b, e := json.Marshal(scan)
	if e != nil {
		log.Fatal(e)
	}
	if e = os.WriteFile(dockerPath+".tmp", b, 0640); e != nil {
		log.Fatal(e)
	}
	if e = os.Rename(dockerPath+".tmp", dockerPath); e != nil {
		log.Fatal(e)
	}
}
func loadDocker(v *wire.SecurityReport) {
	b, e := os.ReadFile(dockerPath)
	var s wire.DockerScan
	if e != nil || json.Unmarshal(b, &s) != nil || time.Since(time.UnixMilli(s.Sampled)) > 150*time.Second {
		v.Warning += "Docker 快照不可用 "
		return
	}
	v.Docker = &s
}
