package main

import (
	"context"
	"github.com/emhr/yezu_cwpp/wire"
	"go.mongodb.org/mongo-driver/v2/bson"
	"strings"
	"testing"
	"time"
)

func sampleReport(now time.Time) *wire.SecurityReport {
	v := &wire.SecurityReport{Id: "demo", Files: map[string]string{"/etc/hosts": strings.Repeat("a", 64)}}
	for i := 0; i < 5; i++ {
		v.Logins = append(v.Logins, &wire.Login{Micros: now.Add(-time.Duration(i) * time.Second).UnixMicro(), Account: "demo", Ip: "192.0.2.5"})
	}
	v.Logins = append(v.Logins, v.Logins[0], &wire.Login{Micros: now.Add(-6 * time.Minute).UnixMicro(), Ip: "192.0.2.5"})
	return v
}
func TestWindow(t *testing.T) {
	now := time.Now()
	rows, counts := loginEvents(sampleReport(now), now)
	if len(rows) != 5 || counts["192.0.2.5"] != 5 {
		t.Fatal(counts)
	}
}
func checkSecurity(t *testing.T, ctx context.Context, a center) {
	c := a.c.Database().Collection("baseline_" + bson.NewObjectID().Hex())
	defer c.Drop(context.Background())
	s := securityStore{a, c}
	now := time.Now().UTC()
	v := sampleReport(now)
	check := func(n int64) {
		t.Helper()
		if e := s.ingest(ctx, v, now); e != nil {
			t.Fatal(e)
		}
		count, e := a.c.CountDocuments(ctx, bson.M{"source": "demo", "active": bson.M{"$exists": true}})
		if e != nil || count != n {
			t.Fatal(count, n, e)
		}
	}
	check(1)
	check(1)
	if n, e := a.c.CountDocuments(ctx, bson.M{"source": "demo"}); e != nil || n != 6 {
		t.Fatal(n, e)
	}
	v.Files["/etc/hosts"] = "missing"
	check(2)
	now = now.Add(6 * time.Minute)
	check(1)
	v.Files["/etc/hosts"] = strings.Repeat("a", 64)
	check(0)
}
