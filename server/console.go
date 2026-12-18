package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/emhr/yezu_cwpp/core"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var wakeScan = make(chan struct{}, 1)

func (a center) policy(ctx context.Context) (core.Policy, error) {
	p := core.Defaults()
	if a.c == nil {
		return p, nil
	}
	err := a.c.Database().Collection("settings").FindOne(ctx, bson.M{"_id": "health"}).Decode(&p)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return core.Defaults(), nil
	}
	if !p.Valid() {
		return p, errors.New("invalid health policy")
	}
	return p, err
}
func (a center) run(d store) {
	for {
		ctx := context.Background()
		p, err := a.policy(ctx)
		if err == nil {
			err = a.scanWith(ctx, d, p)
		}
		if err != nil {
			log.Print("health scan: ", err)
			p = core.Defaults()
		}
		select {
		case <-time.After(time.Duration(p.Interval) * time.Second):
		case <-wakeScan:
		}
	}
}
func (a center) consoleRoutes(m *http.ServeMux, auth func(*http.Request) bool) {
	route := func(pattern string, fn http.HandlerFunc) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			if !auth(r) {
				w.WriteHeader(401)
				return
			}
			if r.Method == "POST" && r.Header.Get("X-Yezu") != "console" {
				w.WriteHeader(403)
				return
			}
			if a.c == nil {
				w.WriteHeader(503)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			fn(w, r)
		})
	}
	route("GET /policy", func(w http.ResponseWriter, r *http.Request) {
		p, e := a.policy(r.Context())
		if e != nil {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(p)
	})
	route("POST /policy", func(w http.ResponseWriter, r *http.Request) {
		var p core.Policy
		if json.NewDecoder(r.Body).Decode(&p) != nil || !p.Valid() {
			w.WriteHeader(400)
			return
		}
		_, e := a.c.Database().Collection("settings").ReplaceOne(r.Context(), bson.M{"_id": "health"}, p, options.Replace().SetUpsert(true))
		if e != nil {
			w.WriteHeader(503)
			return
		}
		select {
		case wakeScan <- struct{}{}:
		default:
		}
		w.WriteHeader(204)
	})
	route("POST /events/{id}/review", func(w http.ResponseWriter, r *http.Request) {
		id, err := bson.ObjectIDFromHex(r.PathValue("id"))
		var v struct{ Action, Note string }
		if err != nil || json.NewDecoder(r.Body).Decode(&v) != nil {
			w.WriteHeader(400)
			return
		}
		v.Note = strings.TrimSpace(v.Note)
		if v.Note == "" || len([]rune(v.Note)) > 300 {
			w.WriteHeader(400)
			return
		}
		now := time.Now().UTC()
		update := bson.M{"$push": bson.M{"reviews": bson.M{"$each": []review{{now, v.Action, v.Note}}, "$slice": -100}}}
		switch v.Action {
		case "误报", "临时例外":
			update["$set"] = bson.M{"expires": now.Add(24 * time.Hour)}
		case "取消例外":
			update["$unset"] = bson.M{"expires": ""}
		case "备注":
		default:
			w.WriteHeader(400)
			return
		}
		res, err := a.c.UpdateOne(r.Context(), bson.M{"_id": id, "active": bson.M{"$exists": true}}, update)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if res.MatchedCount == 0 {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(204)
	})
	// Count all new alerts in each UTC day, independently of the event list limit.
	route("GET /trend", func(w http.ResponseWriter, r *http.Request) {
		since := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -6)
		cur, e := a.c.Aggregate(r.Context(), bson.A{
			bson.M{"$match": bson.M{"start": bson.M{"$gte": since}, "level": bson.M{"$ne": "审计"}}},
			bson.M{"$group": bson.M{"_id": bson.M{"$dateToString": bson.M{"date": "$start", "format": "%Y-%m-%d"}}, "count": bson.M{"$sum": 1}}},
		})
		var counts []struct {
			Day   string `bson:"_id"`
			Count int
		}
		if e != nil || cur.All(r.Context(), &counts) != nil {
			w.WriteHeader(503)
			return
		}
		days := map[string]int{}
		for i := 0; i < 7; i++ {
			days[since.AddDate(0, 0, i).Format("2006-01-02")] = 0
		}
		for _, row := range counts {
			if _, ok := days[row.Day]; ok {
				days[row.Day] = row.Count
			}
		}
		json.NewEncoder(w).Encode(days)
	})
}
