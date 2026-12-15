package main

import (
	"context"
	"crypto/rand"
	"github.com/emhr/yezu_cwpp/wire"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"fmt"
	"github.com/emhr/yezu_cwpp/core"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"log"
	"net"

	"os"
	"runtime"
	"time"
)

func sample(id string) (core.Host, error) {
	h := core.Host{ID: id, OS: runtime.GOOS, Arch: runtime.GOARCH, Mount: "/"}
	if runtime.GOOS == "windows" {
		h.Mount = os.Getenv("SystemDrive") + "\\"
	}
	h.Name, _ = os.Hostname()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			h.IP = n.IP.String()
			break
		}
	}
	c, e := cpu.Percent(time.Second, false)
	if e != nil || len(c) == 0 {
		return h, fmt.Errorf("CPU sample: %v", e)
	}
	m, e := mem.VirtualMemory()
	if e != nil {
		return h, e
	}
	d, e := disk.Usage(h.Mount)
	if e != nil {
		return h, e
	}
	h.CPU, h.RAM, h.Disk = c[0], m.UsedPercent, d.UsedPercent
	return h, nil
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--export-docker" {
		exportDocker()
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--export-ssh" {
		if err := exportSSH(); err != nil {
			log.Fatal(err)
		}
		return
	}
	id := os.Getenv("HOST_ID")
	if id == "" {
		b, e := os.ReadFile("agent.id")
		if os.IsNotExist(e) {
			id = rand.Text()
			if e = os.WriteFile("agent.id", []byte(id), 0600); e != nil {
				log.Fatal(e)
			}
		} else if e != nil {
			log.Fatal(e)
		} else {
			id = string(b)
		}
	}
	addr := os.Getenv("GRPC_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8788"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatal("use a loopback IP or local SSH tunnel for GRPC_ADDR")
	}
	token := os.Getenv("AGENT_TOKEN")
	if len(token) < 24 {
		log.Fatal("missing AGENT_TOKEN")
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	client := wire.NewAgentClient(conn)
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+token)
	go inventoryLoop(ctx, client, id)
	if os.Getenv("YEZU_SECURITY") == "1" {
		go securityLoop(ctx, client, id)
	}
	ticker := time.NewTicker(30 * time.Second)
	for {
		h, e := sample(id)
		if e == nil {
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, e = client.Heartbeat(call, &wire.Metrics{Id: id, Name: h.Name, Os: h.OS, Arch: h.Arch, Ip: h.IP, Mount: h.Mount, Cpu: h.CPU, Ram: h.RAM, Disk: h.Disk}, grpc.WaitForReady(true))
			cancel()
		}
		if e != nil {
			log.Print(e)
		}
		<-ticker.C
	}
}
