package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/emhr/yezu_cwpp/core"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"log"
	"net/http"
	"time"
)

type review struct {
	At           time.Time
	Action, Note string
}
type event struct {
	Reviews                      []review
	Expires                      *time.Time
	ID                           bson.ObjectID `bson:"_id,omitempty"`
	Source, Title, Level, Detail string
	Count                        int
	Start, Last                  time.Time
	Ack, End                     *time.Time
}
type center struct{ c *mongo.Collection }

func (a center) init() error {
	_, e := a.c.Indexes().CreateMany(context.Background(), []mongo.IndexModel{
		{Keys: bson.D{{Key: "active", Value: 1}}, Options: options.Index().SetUnique(true).SetSparse(true)},
		{Keys: bson.D{{Key: "end", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(30 * 86400)},
	})
	return e
}
func (a center) raise(ctx context.Context, key string, v event, now time.Time) error {
	_, e := a.c.UpdateOne(ctx, bson.M{"active": key}, bson.M{
		"$setOnInsert": bson.M{"start": now, "title": v.Title, "level": v.Level},
		"$set":         bson.M{"source": v.Source, "last": now, "detail": v.Detail},
		"$inc":         bson.M{"count": 1}}, options.UpdateOne().SetUpsert(true))
	return e
}
func (a center) finish(ctx context.Context, q bson.M, now time.Time) error {
	_, e := a.c.UpdateMany(ctx, q, bson.M{"$unset": bson.M{"active": ""}, "$set": bson.M{"end": now}})
	return e
}
func (a center) login(ok bool) {
	if a.c == nil {
		return
	}
	now := time.Now().UTC()
	ctx := context.Background()
	var e error
	if ok {
		_, e = a.c.InsertOne(ctx, event{Title: "管理员登录成功", Source: "控制台", Level: "审计", Detail: "admin", Count: 1, Start: now, Last: now, End: &now})
	} else {
		e = a.raise(ctx, "login", event{Title: "控制台登录失败", Source: "控制台", Level: "中", Detail: "连续 5 分钟无新增失败后关闭"}, now)
	}
	if e != nil {
		log.Print("login audit: ", e)
	}
}
func conditions(h core.Host, now time.Time) map[string]event {
	return evaluate(h, now, core.Defaults())
}
func evaluate(h core.Host, now time.Time, p core.Policy) map[string]event {
	out := map[string]event{}
	for _, alarm := range h.Evaluate(now, p).Alerts {
		e := event{Source: h.Name + " · " + h.ID, Level: "中", Title: alarm + " 使用率过高"}
		switch alarm {
		case "心跳超时":
			e.Title = "主机离线"
			e.Level = "高"
			e.Detail = "最近心跳 " + h.Seen.UTC().Format(time.RFC3339)
		case "CPU":
			e.Detail = fmt.Sprintf("%.1f%% ≥ %d%%", h.CPU, p.CPU)
		case "内存":
			e.Detail = fmt.Sprintf("%.1f%% ≥ %d%%", h.RAM, p.RAM)
		case "磁盘":
			e.Detail = fmt.Sprintf("%.1f%% ≥ %d%%", h.Disk, p.Disk)
		}
		out[h.ID+"/"+alarm] = e
	}
	return out
}
func (a center) scan(ctx context.Context, d store) error {
	return a.scanWith(ctx, d, core.Defaults())
}
func (a center) scanWith(ctx context.Context, d store, p core.Policy) error {
	hosts, e := d.list(ctx)
	if e != nil {
		return e
	}
	now := time.Now().UTC()
	if e = a.finish(ctx, bson.M{"active": "login", "last": bson.M{"$lte": now.Add(-5 * time.Minute)}}, now); e != nil {
		return e
	}
	for _, h := range hosts {
		alerts := evaluate(h, now, p)
		clear := []string{}
		for _, kind := range []string{"CPU", "内存", "磁盘", "心跳超时"} {
			key := h.ID + "/" + kind
			if v, ok := alerts[key]; ok {
				if e = a.raise(ctx, key, v, now); e != nil {
					return e
				}
			} else if kind == "心跳超时" || h.Evaluate(now, p).Online {
				clear = append(clear, key)
			}
		}
		if len(clear) > 0 {
			if e = a.finish(ctx, bson.M{"active": bson.M{"$in": clear}}, now); e != nil {
				return e
			}
		}
	}
	return nil
}
func (a center) routes(mux *http.ServeMux, auth func(*http.Request) bool) {
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !auth(r) {
			w.WriteHeader(401)
			return
		}
		if a.c == nil {
			w.WriteHeader(503)
			return
		}
		filter := bson.M{}
		if r.URL.Query().Get("docker") == "1" {
			filter["title"] = bson.M{"$regex": "^容器"}
		}
		cur, e := a.c.Find(r.Context(), filter, options.Find().SetSort(bson.D{{Key: "active", Value: -1}, {Key: "last", Value: -1}}).SetLimit(300))
		rows := []event{}
		if e != nil || cur.All(r.Context(), &rows) != nil {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rows)
	})
	mux.HandleFunc("POST /events/{id}/ack", func(w http.ResponseWriter, r *http.Request) {
		if !auth(r) {
			w.WriteHeader(401)
			return
		}
		id, e := bson.ObjectIDFromHex(r.PathValue("id"))
		if e != nil || r.Header.Get("X-Yezu") != "ack" {
			w.WriteHeader(400)
			return
		}
		res, e := a.c.UpdateOne(r.Context(), bson.M{"_id": id, "active": bson.M{"$exists": true}, "ack": nil}, bson.M{"$set": bson.M{"ack": time.Now().UTC()}, "$push": bson.M{"reviews": review{At: time.Now().UTC(), Action: "确认"}}})
		if e != nil {
			w.WriteHeader(503)
			return
		}
		if res.MatchedCount == 0 {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(204)
	})
}
