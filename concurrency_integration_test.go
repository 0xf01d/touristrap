package main

import (
	"net/http"
	"net/url"
	"sync"
	"testing"
)

func TestIntegrationConcurrentCookieSnapshotAndRotation(t *testing.T) {
	client := NewVeniceClient("", "https://clerk.test", "", nil)
	client.loginJarLoaded = true
	client.loginJar = LoginCookieJar{Version: 1, Browser: "chrome", OS: "linux", Cookies: make([]LoginCookie, 64)}
	for i := range client.loginJar.Cookies {
		client.loginJar.Cookies[i] = LoginCookie{Name: "cookie", Value: "initial", Domain: "clerk.test", Path: "/", HostOnly: true, Secure: true}
	}
	u, _ := url.Parse("https://clerk.test/v1/client")
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				_ = client.cookieHeaderForRequest(u, Session{})
			}
		}()
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				client.mu.Lock()
				client.captureLoginCookie(u, &http.Cookie{Name: "cookie", Value: "rotated", Path: "/", Secure: true})
				client.mu.Unlock()
			}
		}(worker)
	}
	wg.Wait()
}

func TestIntegrationClerkQueryValidationAndDefaults(t *testing.T) {
	client := NewVeniceClient("", "", "", nil)
	client.ClerkQuery = ""
	if got := client.clerkQuery(); got != clerkVersion {
		t.Fatalf("default query = %q", got)
	}
	if err := client.SetClerkQuery(""); err != nil || client.clerkQuery() != clerkVersion {
		t.Fatalf("empty query = %q, %v", client.clerkQuery(), err)
	}
	if err := client.SetClerkQuery("%zz"); err == nil {
		t.Fatal("invalid query accepted")
	}
}
