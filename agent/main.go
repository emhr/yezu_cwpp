package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"github.com/emhr/yezu_cwpp/core"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"log"
	"net"
	"net/http"
	"net/url"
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
	base := os.Getenv("SERVER_URL")
	if base == "" {
		base = "http://127.0.0.1:8787"
	}
	u, e := url.Parse(base)
	if e != nil || !(u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())) {
		log.Fatal("remote servers require HTTPS")
	}
	token := os.Getenv("AGENT_TOKEN")
	if len(token) < 24 {
		log.Fatal("set AGENT_TOKEN (24+ chars)")
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ticker := time.NewTicker(30 * time.Second)
	for {
		h, err := sample(id)
		if err == nil {
			b, _ := json.Marshal(h)
			req, e := http.NewRequest("POST", base+"/heartbeat", bytes.NewReader(b))
			if e != nil {
				log.Fatal(e)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			r, e := client.Do(req)
			err = e
			if e == nil {
				r.Body.Close()
				log.Printf("%s %s", id, r.Status)
			}
		}
		if err != nil {
			log.Print(err)
		}
		<-ticker.C
	}
}
