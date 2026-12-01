package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			w.WriteHeader(status)
		case "/livez":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	t.Setenv("PORT", "1") // KY_PORT wins, as in config.LoadFromEnv
	t.Setenv("KY_PORT", port)

	if err := healthcheck(nil); err != nil {
		t.Fatalf("ready server: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := healthcheck(nil); err == nil {
		t.Fatal("draining server (503) passed the health check")
	}
	if err := healthcheck([]string{"/livez"}); err != nil {
		t.Fatalf("/livez on a draining server: %v", err)
	}
	if err := healthcheck([]string{"livez"}); err == nil {
		t.Fatal("a path without a leading slash was accepted")
	}
	srv.Close()
	if err := healthcheck(nil); err == nil {
		t.Fatal("stopped server passed the health check")
	}
}
