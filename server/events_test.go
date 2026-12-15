package main

import (
	"github.com/emhr/yezu_cwpp/core"
	"testing"
	"time"
)

func TestConditions(t *testing.T) {
	now := time.Now()
	h := core.Host{ID: "lab", Seen: now, CPU: 85, Disk: 90, RAM: 85}
	got := conditions(h, now)
	if len(got) != 3 || got["lab/磁盘"].Level != "中" {
		t.Fatal(got)
	}
	stale := conditions(h, now.Add(91*time.Second))
	if len(stale) != 1 || stale["lab/心跳超时"].Level != "高" {
		t.Fatal(stale)
	}
	h.CPU, h.RAM, h.Disk = 1, 1, 1
	if len(conditions(h, now)) != 0 {
		t.Fatal("unexpected alert")
	}
}
