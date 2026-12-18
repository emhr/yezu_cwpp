package main

import (
	"context"
	"encoding/json"
	"github.com/emhr/yezu_cwpp/core"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPolicy(t *testing.T) {
	p := core.Defaults()
	p.CPU = 25
	if len(evaluate(core.Host{CPU: 26, Seen: time.Now()}, time.Now(), p)) != 1 {
		t.Fatal("custom CPU threshold")
	}
	p.Interval = 200
	if p.Valid() {
		t.Fatal("invalid interval")
	}
}
func TestConsoleMongo(t *testing.T) {
	uri := os.Getenv("TEST_MONGO_URI")
	if uri == "" {
		t.Skip("set TEST_MONGO_URI")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(context.Background())
	database := client.Database("yezu_console_test_" + bson.NewObjectID().Hex())
	defer database.Drop(ctx)
	a := center{database.Collection("events")}
	if err = a.init(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	a.consoleRoutes(mux, func(*http.Request) bool { return true })
	call := func(path, body string, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Yezu", "console")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %d", path, w.Code)
		}
		return w.Body.String()
	}
	call("/policy", "{}", 400)
	call("/policy", `{"CPU":50,"RAM":80,"Disk":85,"Timeout":90,"Interval":20}`, 204)
	p, e := a.policy(ctx)
	if e != nil || p.CPU != 50 {
		t.Fatal(p, e)
	}
	h := core.Host{ID: "test", Name: "test", Seen: time.Now(), CPU: 52}
	if err = a.scanWith(ctx, fake{"test": h}, p); err != nil {
		t.Fatal(err)
	}
	var ev event
	if err = a.c.FindOne(ctx, bson.M{}).Decode(&ev); err != nil {
		t.Fatal(err)
	}
	path := "/events/" + ev.ID.Hex() + "/review"
	call(path, `{"Action":"误报","Note":"test"}`, 204)
	if err = a.c.FindOne(ctx, bson.M{}).Decode(&ev); err != nil || ev.Expires == nil || len(ev.Reviews) != 1 {
		t.Fatal(ev, err)
	}
	call(path, `{"Action":"取消例外","Note":"verified"}`, 204)
	var active event
	if err = a.c.FindOne(ctx, bson.M{}).Decode(&active); err != nil || active.Expires != nil || len(active.Reviews) != 2 {
		t.Fatal(active, err)
	}
	var trend map[string]int
	if json.Unmarshal([]byte(call("/trend", "", 200)), &trend) != nil || len(trend) != 7 || trend[h.Seen.UTC().Format("2006-01-02")] != 1 {
		t.Fatal(trend)
	}
}
