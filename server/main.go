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

//go:embed baseline.js
var baselineJS []byte

//go:embed console.js
var consoleJS []byte

//go:embed console.css
var consoleCSS []byte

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
func api(d store, password string) http.Handler {
	mux := http.NewServeMux()
	var alerts center
	if storage, ok := d.(db); ok {
		alerts.c = storage.c.Database().Collection("events")
	}
	authorized := loginRoutes(mux, password, alerts.login)
	alerts.routes(mux, authorized)
	alerts.consoleRoutes(mux, authorized)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !authorized(r) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", 303)
			} else {
				w.WriteHeader(401)
			}
			return
		}
		if r.URL.Path == "/assets" {
			a, ok := d.(inventoryStore)
			if !ok {
				w.WriteHeader(503)
				return
			}
			doc, e := a.read(r.Context(), r.URL.Query().Get("id"))
			if e != nil {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(doc)
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
		case "/console.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Write(consoleJS)
		case "/console.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Write(consoleCSS)
		case "/baseline.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Write(baselineJS)
		case "/docker":
			storage, ok := d.(db)
			if !ok {
				w.WriteHeader(503)
				return
			}
			rows, e := storage.dockerList(r.Context())
			if e != nil {
				w.WriteHeader(503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(rows)
		case "/hosts":
			hosts, e := d.list(r.Context())
			if e != nil {
				w.WriteHeader(503)
				return
			}
			p, e := alerts.policy(r.Context())
			if e != nil {
				w.WriteHeader(503)
				return
			}
			out := []core.Status{}
			now := time.Now()
			for _, h := range hosts {
				out = append(out, h.Evaluate(now, p))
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
	storage := db{client.Database("yezu").Collection("hosts")}
	alerts := center{client.Database("yezu").Collection("events")}
	if err := alerts.init(); err != nil {
		log.Fatal(err)
	}
	go alerts.run(storage)
	go serveRPC(storage, token)
	s := http.Server{Addr: addr, Handler: api(storage, p), ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	log.Fatal(s.ListenAndServe())
}
