package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/emhr/yezu_cwpp/wire"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"regexp"
	"time"
)

var containerID = regexp.MustCompile("^[a-f0-9]{64}$")
var containerName = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,255}$")
var actions = map[string]string{"start": "启动", "create": "创建", "die": "退出", "destroy": "删除", "restart": "重启", "oom": "内存耗尽"}
var rules = map[string]string{
	"privileged":   "特权模式",
	"hostPID":      "共享宿主机 PID",
	"hostNetwork":  "共享宿主机网络",
	"adminCap":     "额外管理权限",
	"dockerSocket": "挂载 Docker 套接字",
	"hostWrite":    "宿主机关键目录可写",
	"process":      "可疑进程名",
}

// A missing map denotes a legacy or incomplete snapshot. Empty slices mean
// that the configuration checks ran and none of them matched.
func configFailures(v *wire.DockerScan) map[string][]string {
	if len(v.Containers) != int(v.Running) {
		return nil
	}
	failed := map[string][]string{}
	for _, c := range v.Containers {
		if _, exists := failed[c.Id]; exists {
			return nil
		}
		failed[c.Id] = []string{}
	}
	for _, f := range v.Findings {
		if f.Rule == "process" {
			continue
		}
		if _, ok := failed[f.Container]; !ok {
			return nil
		}
		failed[f.Container] = append(failed[f.Container], f.Rule)
	}
	return failed
}

type dockerStatus struct {
	ConfigFailures    map[string][]string
	ID                string `bson:"_id"`
	Host              string
	Seen              time.Time
	Running, Findings int
	Containers        []*wire.ContainerProcesses
}

func validScan(s *wire.DockerScan, now time.Time) bool {
	age := now.Sub(time.UnixMilli(s.Sampled))
	if age > 3*time.Minute || age < -time.Minute || s.Running < 0 || len(s.Findings) > 1024 || len(s.Actions) > 512 {
		return false
	}
	count := 0
	if len(s.Containers) > 0 && len(s.Containers) != int(s.Running) {
		return false
	}
	for _, c := range s.Containers {
		if !containerID.MatchString(c.Id) || !containerName.MatchString(c.Name) || len(c.Processes) > 1000 || int(c.Total) < len(c.Processes) {
			return false
		}
		count += len(c.Processes)
		if count > 8000 {
			return false
		}
		for _, p := range c.Processes {
			if p.Pid <= 0 || p.Ppid < 0 || p.Name == "" || len(p.Name) > 256 {
				return false
			}
		}
	}
	for _, f := range s.Findings {
		if !containerID.MatchString(f.Container) || !containerName.MatchString(f.Name) || rules[f.Rule] == "" {
			return false
		}
		if f.Rule == "process" {
			if !containerName.MatchString(f.Process) {
				return false
			}
		} else if f.Process != "" {
			return false
		}
	}
	for _, a := range s.Actions {
		delta := time.UnixMilli(s.Sampled).Sub(time.Unix(0, a.Nanos))
		if delta < 0 || delta > 4*time.Minute || !containerID.MatchString(a.Container) || len(a.Name) > 255 || actions[a.Action] == "" {
			return false
		}
	}
	return true
}
func (s securityStore) docker(ctx context.Context, id string, v *wire.DockerScan) error {
	sid := "docker/" + id
	at := time.UnixMilli(v.Sampled).UTC()
	var prev dockerStatus
	err := s.baseline.FindOne(ctx, bson.M{"_id": sid}).Decode(&prev)
	if err != nil && err != mongo.ErrNoDocuments {
		return err
	}
	if !at.After(prev.Seen) {
		return nil
	}
	a := s.events
	var writes []mongo.WriteModel
	for _, x := range v.Actions {
		sum := sha256.Sum256([]byte(fmt.Sprintf("docker/%s/%s/%s/%d", id, x.Container, x.Action, x.Nanos)))
		t := time.Unix(0, x.Nanos).UTC()
		row := event{ID: bson.ObjectID(sum[:12]), Source: id, Title: "容器" + actions[x.Action], Level: "审计", Detail: x.Name + " · " + x.Container[:12], Count: 1, Start: t, Last: t, End: &t}
		writes = append(writes, mongo.NewUpdateOneModel().SetFilter(bson.M{"_id": row.ID}).SetUpdate(bson.M{"$setOnInsert": row}).SetUpsert(true))
	}
	if len(writes) > 0 {
		if _, err = a.c.BulkWrite(ctx, writes, options.BulkWrite().SetOrdered(false)); err != nil {
			return err
		}
	}
	keep := []string{}
	for _, f := range v.Findings {
		k := id + "/docker/" + f.Container + "/" + f.Rule + "/" + f.Process
		keep = append(keep, k)
		level := "高"
		if f.Rule == "hostNetwork" {
			level = "中"
		}
		detail := f.Name + " · " + f.Container[:12]
		if f.Process != "" {
			detail += " · " + f.Process + "（需核实）"
		}
		if err = a.raise(ctx, k, event{Source: id, Title: "容器" + rules[f.Rule], Level: level, Detail: detail}, at); err != nil {
			return err
		}
	}
	if err = a.finish(ctx, bson.M{"source": id, "active": bson.M{"$regex": "^" + regexp.QuoteMeta(id) + "/docker/", "$nin": keep}}, at); err != nil {
		return err
	}
	_, err = s.baseline.ReplaceOne(ctx, bson.M{"_id": sid}, dockerStatus{ID: sid, Host: id, Seen: at, Running: int(v.Running), Findings: len(keep), Containers: v.Containers, ConfigFailures: configFailures(v)}, options.Replace().SetUpsert(true))
	return err
}
func (d db) dockerList(ctx context.Context) ([]dockerStatus, error) {
	cur, e := d.c.Database().Collection("baseline").Find(ctx, bson.M{"_id": bson.M{"$regex": "^docker/"}})
	if e != nil {
		return nil, e
	}
	rows := []dockerStatus{}
	e = cur.All(ctx, &rows)
	return rows, e
}
