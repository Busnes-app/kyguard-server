package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// healthcheck is the image's HEALTHCHECK: the runtime image has no shell or wget, so the
// binary asks its own server on loopback (path, default /readyz) and fails unless it gets 200.
// The port is read as config.LoadFromEnv reads it.
func healthcheck(args []string) error {
	path := "/readyz"
	if len(args) > 0 {
		path = args[0]
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("healthcheck: path %q must start with /", path)
	}
	port := 8080
	for _, key := range []string{"PORT", "KY_PORT"} { // KY_PORT wins
		if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil {
			port = n
		}
	}
	client := http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{}} // no proxy
	resp, err := client.Get("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + path)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return nil
}
