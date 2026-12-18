package main

import (
	"context"
	"github.com/emhr/yezu_cwpp/core"
	"github.com/emhr/yezu_cwpp/wire"
	"google.golang.org/grpc/metadata"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fake map[string]core.Host

func (f fake) put(_ context.Context, h core.Host) error { f[h.ID] = h; return nil }
func (f fake) list(context.Context) ([]core.Host, error) {
	var out []core.Host
	for _, h := range f {
		out = append(out, h)
	}
	return out, nil
}
func TestAPI(t *testing.T) {
	f := fake{}
	a := api(f, "pass")
	var session *http.Cookie
	call := func(method, path, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if session != nil {
			r.AddCookie(session)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		if method == "POST" && path == "/login" && want == 204 {
			session = w.Result().Cookies()[0]
			if !session.HttpOnly {
				t.Fatal("cookie")
			}
		}
	}
	call("GET", "/", "", 303)
	for _, path := range []string{"/trend", "/policy", "/console.js", "/console.css", "/baseline.js"} {
		call("GET", path, "", 401)
	}
	call("POST", "/policy", "", 401)
	call("POST", "/events/123/review", "", 401)
	call("GET", "/assets", "", 401)
	call("GET", "/events", "", 401)
	call("GET", "/docker", "", 401)
	call("POST", "/events/123/ack", "", 401)
	call("POST", "/login", "username=admin&password=bad", 401)
	call("POST", "/login", "username=admin&password=pass", 204)
	call("GET", "/", "", 200)
	call("GET", "/baseline.js", "", 200)
	call("GET", "/hosts", "", 200)
	call("POST", "/logout", "", 303)
	call("GET", "/hosts", "", 401)
}
func TestRPC(t *testing.T) {
	f := fake{}
	s := rpcServer{hosts: f, token: "secret"}
	m := &wire.Metrics{Id: "a", Name: "one", Cpu: 85, Ram: 85, Disk: 90}
	if _, e := s.Heartbeat(context.Background(), m); e == nil {
		t.Fatal("missing auth")
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer secret"))
	for _, id := range []string{"a", "a", "b"} {
		m.Id = id
		if _, e := s.Heartbeat(ctx, m); e != nil {
			t.Fatal(e)
		}
	}
	h := f["a"]
	if len(f) != 2 || len(h.Status(h.Seen).Alerts) != 3 || !h.Status(h.Seen.Add(90*time.Second)).Online || h.Status(h.Seen.Add(91*time.Second)).Online {
		t.Fatal("state")
	}
	m.Cpu = 101
	if _, e := s.Heartbeat(ctx, m); e == nil {
		t.Fatal("invalid CPU")
	}
}
