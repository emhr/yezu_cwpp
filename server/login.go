package main

import (
	"crypto/rand"
	_ "embed"
	"net/http"
	"sync"
	"time"
)

//go:embed login.html
var loginPage []byte

func loginRoutes(mux *http.ServeMux, password string, audit func(bool)) func(*http.Request) bool {
	var mu sync.Mutex
	sessions := map[string]time.Time{}
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(loginPage)
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.PostFormValue("username") != "admin" || !same(r.PostFormValue("password"), password) {
			audit(false)
			http.Error(w, "invalid login", 401)
			return
		}
		audit(true)
		id := rand.Text()
		mu.Lock()
		for k, v := range sessions {
			if time.Now().After(v) {
				delete(sessions, k)
			}
		}
		sessions[id] = time.Now().Add(8 * time.Hour)
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "yezu", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 28800})
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		if c, e := r.Cookie("yezu"); e == nil {
			mu.Lock()
			delete(sessions, c.Value)
			mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "yezu", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/login", 303)
	})
	return func(r *http.Request) bool {
		c, e := r.Cookie("yezu")
		if e != nil {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		return time.Now().Before(sessions[c.Value])
	}
}
