package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"github.com/emhr/yezu_cwpp/core"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"log"
	"net/http"
	"os"
	"regexp"
	"time"
)

//go:embed index.html
var page []byte

type store interface {
	put(context.Context, core.Host) error
	list(context.Context) ([]core.Host, error)
}
type db struct{ c *mongo.Collection }

func (d db) put(ctx context.Context, h core.Host) error {
	_, e := d.c.ReplaceOne(ctx, bson.M{"_id": h.ID}, h, options.Replace().SetUpsert(true))
	return e
}
func (d db) list(ctx context.Context) ([]core.Host, error) {
	cur, e := d.c.Find(ctx, bson.M{}, options.Find().SetSort(bson.M{"seen": -1}))
	if e != nil {
		return nil, e
	}
	var hosts []core.Host
	e = cur.All(ctx, &hosts)
	return hosts, e
}

var validID = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,80}$")

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func api(d store, token, password string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if !same(r.Header.Get("Authorization"), "Bearer "+token) {
			w.WriteHeader(401)
			return
		}
		var h core.Host
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&h) != nil || !validID.MatchString(h.ID) || h.Name == "" || h.CPU < 0 || h.CPU > 100 || h.RAM < 0 || h.RAM > 100 || h.Disk < 0 || h.Disk > 100 {
			w.WriteHeader(400)
			return
		}
		h.Seen = time.Now().UTC()
		if d.put(r.Context(), h) != nil {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || !same(p, password) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Yezu"`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
		case "/hosts":
			hosts, e := d.list(r.Context())
			if e != nil {
				w.WriteHeader(503)
				return
			}
			out := []core.Status{}
			now := time.Now()
			for _, h := range hosts {
				out = append(out, h.Status(now))
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(out)
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}
func main() {
	token, p := os.Getenv("AGENT_TOKEN"), os.Getenv("ADMIN_PASSWORD")
	if len(token) < 24 || len(p) < 12 || token == p {
		log.Fatal("set distinct AGENT_TOKEN (24+) and ADMIN_PASSWORD (12+)")
	}
	uri := os.Getenv("MONGO_URI")
	if uri == "" {
		uri = "mongodb://127.0.0.1:27017"
	}
	client, e := mongo.Connect(options.Client().ApplyURI(uri).SetTimeout(5 * time.Second))
	if e != nil {
		log.Fatal("invalid MongoDB configuration")
	}
	if client.Ping(context.Background(), nil) != nil {
		log.Fatal("MongoDB unavailable")
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	log.Print("Yezu CWPP ", addr)
	s := http.Server{Addr: addr, Handler: api(db{client.Database("yezu").Collection("hosts")}, token, p), ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	log.Fatal(s.ListenAndServe())
}
