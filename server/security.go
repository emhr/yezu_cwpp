package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/emhr/yezu_cwpp/wire"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var validHash = regexp.MustCompile("^(missing|[0-9a-f]{64})$")
var monitored = map[string]bool{"/etc/passwd": true, "/etc/group": true, "/etc/hosts": true, "/etc/ssh/sshd_config": true}

func (s *rpcServer) Security(ctx context.Context, v *wire.SecurityReport) (*wire.Ack, error) {
	if err := s.auth(ctx, v.Id); err != nil {
		return nil, err
	}
	if v.Docker != nil && !validScan(v.Docker, time.Now()) {
		return nil, status.Error(codes.InvalidArgument, "invalid docker snapshot")
	}
	if len(v.Logins) > 2000 || len(v.Warning) > 512 {
		return nil, status.Error(codes.InvalidArgument, "invalid report")
	}
	for k, x := range v.Files {
		if !monitored[k] || !validHash.MatchString(x) {
			return nil, status.Error(codes.InvalidArgument, "invalid digest")
		}
	}
	for _, l := range v.Logins {
		if len(l.Account) > 64 || net.ParseIP(l.Ip) == nil {
			return nil, status.Error(codes.InvalidArgument, "invalid login")
		}
	}
	if err := s.security.ingest(ctx, v, time.Now().UTC()); err != nil {
		return nil, status.Error(codes.Unavailable, "security storage unavailable")
	}
	return &wire.Ack{}, nil
}

type securityStore struct {
	events   center
	baseline *mongo.Collection
}

func loginEvents(v *wire.SecurityReport, now time.Time) ([]event, map[string]int) {
	counts := map[string]int{}
	rows := []event{}
	seen := map[bson.ObjectID]bool{}
	for _, l := range v.Logins {
		at := time.UnixMicro(l.Micros).UTC()
		if at.After(now.Add(30*time.Second)) || at.Before(now.Add(-5*time.Minute)) {
			continue
		}
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%s/%s/%t", v.Id, l.Micros, l.Ip, l.Account, l.Accepted)))
		id := bson.ObjectID(sum[:12])
		if seen[id] {
			continue
		}
		seen[id] = true
		title := "SSH 登录成功"
		if !l.Accepted {
			title = "SSH 登录失败"
			counts[l.Ip]++
		}
		rows = append(rows, event{ID: id, Source: v.Id, Title: title, Level: "审计", Detail: l.Account + " · " + l.Ip, Count: 1, Start: at, Last: at, End: &at})
	}
	return rows, counts
}
func (s securityStore) ingest(ctx context.Context, v *wire.SecurityReport, now time.Time) error {
	a := s.events
	if v.Docker != nil {
		if err := s.docker(ctx, v.Id, v.Docker); err != nil {
			return err
		}
	}
	rows, counts := loginEvents(v, now)
	writes := []mongo.WriteModel{}
	for _, row := range rows {
		writes = append(writes, mongo.NewUpdateOneModel().SetFilter(bson.M{"_id": row.ID}).SetUpdate(bson.M{"$setOnInsert": row}).SetUpsert(true))
	}
	if len(writes) > 0 {
		if _, e := a.c.BulkWrite(ctx, writes, options.BulkWrite().SetOrdered(false)); e != nil {
			return e
		}
	}
	var rules []string
	for ip, n := range counts {
		if n < 5 {
			continue
		}
		key := v.Id + "/ssh/" + ip
		rules = append(rules, key)
		if e := a.raise(ctx, key, event{Source: v.Id, Title: "SSH 高频登录失败", Level: "高", Detail: fmt.Sprintf("%s · 近 5 分钟 %d 次失败", ip, n)}, now); e != nil {
			return e
		}
	}
	if !strings.Contains(v.Warning, "SSH") {
		q := bson.M{"source": v.Id, "title": "SSH 高频登录失败", "active": bson.M{"$exists": true}}
		if len(rules) > 0 {
			q["active"] = bson.M{"$exists": true, "$nin": rules}
		}
		if e := a.finish(ctx, q, now); e != nil {
			return e
		}
	}
	warningKey := v.Id + "/monitor"
	if v.Warning != "" {
		if e := a.raise(ctx, warningKey, event{Source: v.Id, Title: "安全采集异常", Level: "中", Detail: v.Warning}, now); e != nil {
			return e
		}
	} else if e := a.finish(ctx, bson.M{"active": warningKey}, now); e != nil {
		return e
	}
	for path, digest := range v.Files {
		key := v.Id + "/file" + path
		var saved struct{ Hash string }
		e := s.baseline.FindOneAndUpdate(ctx, bson.M{"_id": key}, bson.M{"$setOnInsert": bson.M{"hash": digest, "created": now}}, options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&saved)
		if e != nil {
			return e
		}
		if saved.Hash == digest {
			if e = a.finish(ctx, bson.M{"active": key}, now); e != nil {
				return e
			}
		} else {
			detail := fmt.Sprintf("%s · %.12s → %.12s", path, saved.Hash, digest)
			if e = a.raise(ctx, key, event{Source: v.Id, Title: "关键文件变更", Level: "高", Detail: detail}, now); e != nil {
				return e
			}
		}
	}
	return nil
}
