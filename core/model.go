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

type Policy struct {
	CPU, RAM, Disk, Timeout, Interval int
}

func Defaults() Policy { return Policy{85, 85, 90, 90, 15} }

func (p Policy) Valid() bool {
	return p.CPU >= 1 && p.CPU <= 100 && p.RAM >= 1 && p.RAM <= 100 && p.Disk >= 1 && p.Disk <= 100 && p.Timeout >= 60 && p.Timeout <= 3600 && p.Interval >= 10 && p.Interval <= 300 && p.Interval <= p.Timeout
}
func (h Host) Status(now time.Time) Status { return h.Evaluate(now, Defaults()) }
func (h Host) Evaluate(now time.Time, p Policy) Status {
	s := Status{Host: h, Online: now.Sub(h.Seen) <= time.Duration(p.Timeout)*time.Second, Alerts: []string{}}
	if !s.Online {
		s.Alerts = append(s.Alerts, "心跳超时")
		return s
	}
	if h.CPU >= float64(p.CPU) {
		s.Alerts = append(s.Alerts, "CPU")
	}
	if h.RAM >= float64(p.RAM) {
		s.Alerts = append(s.Alerts, "内存")
	}
	if h.Disk >= float64(p.Disk) {
		s.Alerts = append(s.Alerts, "磁盘")
	}
	return s
}
