package core

import "time"

type Host struct {
	ID                        string `bson:"_id"`
	Name, OS, Arch, IP, Mount string
	CPU, RAM, Disk            float64
	Seen                      time.Time
}
type Status struct {
	Host
	Online bool
	Alerts []string
}

func (h Host) Status(now time.Time) Status {
	s := Status{Host: h, Online: now.Sub(h.Seen) <= 90*time.Second, Alerts: []string{}}
	if !s.Online {
		s.Alerts = append(s.Alerts, "心跳超时")
		return s
	}
	if h.CPU >= 85 {
		s.Alerts = append(s.Alerts, "CPU")
	}
	if h.RAM >= 85 {
		s.Alerts = append(s.Alerts, "内存")
	}
	if h.Disk >= 90 {
		s.Alerts = append(s.Alerts, "磁盘")
	}
	return s
}
