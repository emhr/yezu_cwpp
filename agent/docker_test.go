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
	findings := inspectRisk("sample", c, "PID COMMAND\n1 cdk\n2 cdk\n3 redis-server\n")
	if len(findings) != 7 || findings[6].Process != "cdk" {
		t.Fatal(findings)
	}
	if len(inspectRisk("sample", dockerConfig{}, "PID COMMAND\n3 redis-server\n")) != 0 {
		t.Fatal("false alert")
	}
}
