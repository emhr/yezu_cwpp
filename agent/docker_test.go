package main

import (
	"encoding/json"
	"testing"
)

func TestDockerRules(t *testing.T) {
	var c dockerConfig
	if err := json.Unmarshal([]byte(`{"Name":"/test","Privileged":true,"PID":"host","Network":"host","Caps":["SYS_ADMIN"],"Mounts":[{"Source":"/run/docker.sock"},{"Source":"/etc","RW":true}]}`), &c); err != nil {
		t.Fatal(err)
	}
	findings := inspectRisk("sample", c, parseDockerTop("PID PPID COMMAND\n1 0 cdk\n2 1 cdk\n3 1 redis-server\n"))
	if len(findings) != 7 || findings[6].Process != "cdk" {
		t.Fatal(findings)
	}
	if len(inspectRisk("sample", dockerConfig{}, parseDockerTop("PID PPID COMMAND\n3 1 redis-server\n"))) != 0 {
		t.Fatal("false alert")
	}
}

func TestDockerTop(t *testing.T) {
	rows := parseDockerTop("PID PPID COMMAND\n101 0 init\n222 101 worker pool\nnot a pid\n")
	if len(rows) != 2 || rows[1].Pid != 222 || rows[1].Ppid != 101 || rows[1].Name != "worker pool" {
		t.Fatal(rows)
	}
}
