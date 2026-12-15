package main

import (
	"context"
	"github.com/emhr/yezu_cwpp/core"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// Uses a unique disposable collection, never the live events collection.
func TestEventLifecycle(t *testing.T) {
	uri := os.Getenv("TEST_MONGO_URI")
	if uri == "" {
		t.Skip("set TEST_MONGO_URI")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, e := mongo.Connect(options.Client().ApplyURI(uri))
	if e != nil {
		t.Fatal(e)
	}
	defer client.Disconnect(context.Background())
	c := client.Database("yezu_test").Collection("events_" + bson.NewObjectID().Hex())
	defer c.Drop(context.Background())
	a := center{c}
	if e = a.init(); e != nil {
		t.Fatal(e)
	}
	h := core.Host{ID: "lab", Name: "demo", CPU: 99, Seen: time.Now()}
	scan := func() {
		t.Helper()
		if e := a.scan(ctx, fake{"lab": h}); e != nil {
			t.Fatal(e)
		}
	}
	scan()
	scan()
	var ev event
	if e = c.FindOne(ctx, bson.M{}).Decode(&ev); e != nil || ev.Count != 2 {
		t.Fatal(ev, e)
	}
	m := http.NewServeMux()
	a.routes(m, func(*http.Request) bool { return true })
	req := httptest.NewRequest("POST", "/events/"+ev.ID.Hex()+"/ack", nil)
	req.Header.Set("X-Yezu", "ack")
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
	h.CPU = 5
	scan()
	if e = c.FindOne(ctx, bson.M{}).Decode(&ev); e != nil || ev.End == nil || ev.Ack == nil {
		t.Fatal(ev, e)
	}
	h.CPU = 95
	scan()
	if n, e := c.CountDocuments(ctx, bson.M{}); e != nil || n != 2 {
		t.Fatal(n, e)
	}
	a.login(true)
	a.login(false)
	a.login(false)
	if n, e := c.CountDocuments(ctx, bson.M{}); e != nil || n != 4 {
		t.Fatal(n, e)
	}
	checkSecurity(t, ctx, a)
	checkDocker(t, ctx, a)
}
