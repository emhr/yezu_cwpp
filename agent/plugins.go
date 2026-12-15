package main

import (
	"context"
	"github.com/emhr/yezu_cwpp/wire"
	netstat "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
	"google.golang.org/grpc"
	"log"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

type collector func(context.Context, *wire.Group) error

var plugins = map[string]collector{
	"process": processes, "port": ports, "software": software, "container": containers,
}

func add(g *wire.Group, k, v, d string) {
	if len(g.Rows) >= 3000 {
		g.Warning = "仅展示前 3000 条"
		return
	}
	g.Rows = append(g.Rows, &wire.Item{Name: k, Value: v, Detail: d})
}
func processes(ctx context.Context, g *wire.Group) error {
	ps, e := process.ProcessesWithContext(ctx)
	if e != nil {
		return e
	}
	for _, p := range ps {
		n, e := p.NameWithContext(ctx)
		if e != nil {
			continue
		}
		parent, _ := p.PpidWithContext(ctx)
		add(g, n, strconv.Itoa(int(p.Pid)), strconv.Itoa(int(parent)))
	}
	return ctx.Err()
}
func ports(ctx context.Context, g *wire.Group) error {
	conns, e := netstat.ConnectionsWithoutUidsWithContext(ctx, "tcp")
	if e != nil {
		return e
	}
	for _, c := range conns {
		if c.Status == "LISTEN" {
			pid := "—"
			if c.Pid > 0 {
				pid = strconv.Itoa(int(c.Pid))
			}
			add(g, c.Laddr.IP, strconv.Itoa(int(c.Laddr.Port)), pid)
		}
	}
	return ctx.Err()
}
func software(ctx context.Context, g *wire.Group) error {
	b, e := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n").Output()
	if e != nil {
		return e
	}
	for _, s := range strings.Split(string(b), "\n") {
		f := strings.Split(s, "\t")
		if len(f) == 4 && strings.HasPrefix(f[0], "ii") {
			add(g, f[1], f[2], f[3])
		}
	}
	return nil
}
func containers(_ context.Context, g *wire.Group) error {
	const path = "/run/yezu-inventory/docker.tsv"
	info, e := os.Stat(path)
	if e != nil {
		return e
	}
	if time.Since(info.ModTime()) > 3*time.Minute {
		g.Warning = "容器快照已过期"
		return nil
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	for _, s := range strings.Split(string(b), "\n") {
		f := strings.Split(s, "\t")
		if len(f) == 3 {
			add(g, f[0], f[1], f[2])
		}
	}
	return nil
}
func collect(ctx context.Context, id, enabled string) *wire.Snapshot {
	snap := &wire.Snapshot{Id: id}
	if enabled == "" {
		enabled = "process,port,software,container"
	}
	for _, name := range strings.Split(enabled, ",") {
		fn := plugins[name]
		g := &wire.Group{Kind: name}
		task, cancel := context.WithTimeout(ctx, 12*time.Second)
		if fn == nil {
			g.Warning = "未知插件"
		} else if err := fn(task, g); err != nil {
			g.Warning = "采集不可用，请检查环境或权限"
			log.Printf("%s: %v", name, err)
		}
		cancel()
		sort.SliceStable(g.Rows, func(i, j int) bool { return g.Rows[i].Name < g.Rows[j].Name })
		snap.Groups = append(snap.Groups, g)
	}
	return snap
}
func inventoryLoop(ctx context.Context, c wire.AgentClient, id string) {
	for {
		snap := collect(ctx, id, os.Getenv("PLUGINS"))
		call, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := c.Inventory(call, snap, grpc.WaitForReady(true))
		cancel()
		delay := 2 * time.Minute
		if err != nil {
			log.Print(err)
			delay = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
