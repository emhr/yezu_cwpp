package main

import (
	"context"
	"github.com/emhr/yezu_cwpp/wire"
	"go.mongodb.org/mongo-driver/v2/bson"
	"strings"
	"testing"
	"time"
)

func scanSample(now time.Time) *wire.DockerScan {
	id := strings.Repeat("a", 64)
	return &wire.DockerScan{Sampled: now.UnixMilli(), Running: 1,
		Findings: []*wire.Finding{{Container: id, Name: "demo", Rule: "process", Process: "cdk"}, {Container: id, Name: "demo", Rule: "privileged"}},
		Actions:  []*wire.Lifecycle{{Container: id, Name: "demo", Nanos: now.Add(-time.Second).UnixNano(), Action: "start"}}}
}
func TestDockerValidation(t *testing.T) {
	now := time.Now()
	v := scanSample(now)
	if !validScan(v, now) || validScan(v, now.Add(10*time.Minute)) {
		t.Fatal("age")
	}
	v.Findings[0].Container = "bad"
	if validScan(v, now) {
		t.Fatal("bad id accepted")
	}
}
func checkDocker(t *testing.T, ctx context.Context, a center) {
	c := a.c.Database().Collection("scan_" + bson.NewObjectID().Hex())
	defer c.Drop(context.Background())
	s := securityStore{a, c}
	v := scanSample(time.Now())
	v.Containers = []*wire.ContainerProcesses{{Id: strings.Repeat("a", 64), Name: "demo", Total: 1, Processes: []*wire.ProcessInfo{{Pid: 55, Ppid: 1, Name: "worker"}}}}
	check := func(active int64) {
		t.Helper()
		if err := s.docker(ctx, "dock", v); err != nil {
			t.Fatal(err)
		}
		n, err := a.c.CountDocuments(ctx, bson.M{"source": "dock", "active": bson.M{"$exists": true}})
		if n != active || err != nil {
			t.Fatal(n, err)
		}
	}
	check(2)
	var stored dockerStatus
	if err := c.FindOne(ctx, bson.M{"_id": "docker/dock"}).Decode(&stored); err != nil || len(stored.Containers) != 1 || len(stored.Containers[0].Processes) != 1 || stored.Containers[0].Processes[0].Pid != 55 {
		t.Fatal(stored, err)
	}
	check(2)
	v.Sampled += 1000
	v.Findings = nil
	check(0)
	v.Sampled += 1000
	v.Findings = scanSample(time.Now()).Findings
	check(2)
	if n, err := a.c.CountDocuments(ctx, bson.M{"source": "dock"}); n != 5 || err != nil {
		t.Fatal(n, err)
	}
}

func TestConfigFailures(t *testing.T) {
	v := scanSample(time.Now())
	if configFailures(v) != nil {
		t.Fatal("missing container list")
	}
	id := v.Findings[0].Container
	v.Containers = []*wire.ContainerProcesses{{Id: id, Name: "demo"}}
	got := configFailures(v)
	if len(got[id]) != 1 || got[id][0] != "privileged" {
		t.Fatal(got)
	}
	v.Findings = v.Findings[:1]
	b, err := bson.Marshal(dockerStatus{ConfigFailures: configFailures(v)})
	var saved dockerStatus
	if err != nil || bson.Unmarshal(b, &saved) != nil || saved.ConfigFailures[id] == nil || len(saved.ConfigFailures[id]) != 0 {
		t.Fatal("clean result lost")
	}
	v.Containers[0].Id = strings.Repeat("b", 64)
	v.Findings = scanSample(time.Now()).Findings
	if configFailures(v) != nil {
		t.Fatal("orphaned finding")
	}
}
