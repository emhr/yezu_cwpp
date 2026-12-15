package main

import (
	"context"
	"encoding/json"
	"github.com/emhr/yezu_cwpp/core"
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
	a := api(f, "secret", "pass")
	call := func(method, path, body string, auth bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			if method == "POST" {
				r.Header.Set("Authorization", "Bearer secret")
			} else {
				r.SetBasicAuth("admin", "pass")
			}
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		return w.Body.String()
	}
	call("GET", "/hosts", "", false, 401)
	call("GET", "/", "", true, 200)
	call("POST", "/heartbeat", "{}", false, 401)
	call("POST", "/heartbeat", `{"ID":"a","Name":"one","CPU":101}`, true, 400)
	for _, id := range []string{"a", "a", "b"} {
		call("POST", "/heartbeat", `{"ID":"`+id+`","Name":"one","CPU":85,"RAM":85,"Disk":90}`, true, 204)
	}
	var rows []core.Status
	if json.Unmarshal([]byte(call("GET", "/hosts", "", true, 200)), &rows) != nil || len(rows) != 2 || len(rows[0].Alerts) != 3 || !rows[0].Online {
		t.Fatal(rows)
	}
	h := f["a"]
	if !h.Status(h.Seen.Add(90*time.Second)).Online || h.Status(h.Seen.Add(91*time.Second)).Online {
		t.Fatal("timeout boundary")
	}
}
