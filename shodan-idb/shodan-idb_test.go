package shodanidb_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	shodanidb "github.com/tamnd/shodan-idb-cli/shodan-idb"
)

const fakeIPInfoJSON = `{
  "ip": "8.8.8.8",
  "ports": [53, 443],
  "hostnames": ["dns.google"],
  "tags": ["cloud"],
  "cpes": ["cpe:/o:linux:linux_kernel"],
  "vulns": ["CVE-2021-12345"]
}`

const fakeNotFoundJSON = `{"detail":"No information available"}`

func newTestClient(ts *httptest.Server) *shodanidb.Client {
	cfg := shodanidb.DefaultConfig()
	cfg.BaseURL = ts.URL
	cfg.Rate = 0
	return shodanidb.NewClient(cfg)
}

func TestLookupSendsUserAgent(t *testing.T) {
	var gotUA string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		_, _ = fmt.Fprint(w, fakeIPInfoJSON)
	}))
	defer ts.Close()

	c := newTestClient(ts)
	_, err := c.Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if gotUA == "" {
		t.Error("User-Agent not sent")
	}
}

func TestLookupParsesIPInfo(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, fakeIPInfoJSON)
	}))
	defer ts.Close()

	c := newTestClient(ts)
	info, err := c.Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if info.IP != "8.8.8.8" {
		t.Errorf("IP = %q, want 8.8.8.8", info.IP)
	}
	if len(info.Ports) != 2 || info.Ports[0] != 53 {
		t.Errorf("Ports = %v, want [53 443]", info.Ports)
	}
	if len(info.Hostnames) != 1 || info.Hostnames[0] != "dns.google" {
		t.Errorf("Hostnames = %v", info.Hostnames)
	}
	if len(info.Tags) != 1 || info.Tags[0] != "cloud" {
		t.Errorf("Tags = %v", info.Tags)
	}
	if len(info.CPEs) != 1 {
		t.Errorf("CPEs = %v", info.CPEs)
	}
	if len(info.Vulns) != 1 || info.Vulns[0] != "CVE-2021-12345" {
		t.Errorf("Vulns = %v", info.Vulns)
	}
}

func TestLookupNotFound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, fakeNotFoundJSON)
	}))
	defer ts.Close()

	c := newTestClient(ts)
	info, err := c.Lookup(context.Background(), "192.0.2.1")
	if err != nil {
		t.Fatalf("expected nil error for 404, got: %v", err)
	}
	if info == nil {
		t.Fatal("expected non-nil IPInfo for 404")
	}
	if info.IP != "192.0.2.1" {
		t.Errorf("IP = %q, want 192.0.2.1", info.IP)
	}
	if len(info.Ports) != 0 {
		t.Errorf("Ports should be empty for 404, got %v", info.Ports)
	}
}

func TestBatchMultipleIPs(t *testing.T) {
	var requests []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path)
		_, _ = fmt.Fprint(w, fakeIPInfoJSON)
	}))
	defer ts.Close()

	c := newTestClient(ts)
	results, err := c.Batch(context.Background(), []string{"8.8.8.8", "1.1.1.1", "208.67.222.222"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("len(results) = %d, want 3", len(results))
	}
	if len(requests) != 3 {
		t.Errorf("server received %d requests, want 3", len(requests))
	}
}

func TestLookupRetriesOn503(t *testing.T) {
	var hits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, fakeIPInfoJSON)
	}))
	defer ts.Close()

	cfg := shodanidb.DefaultConfig()
	cfg.BaseURL = ts.URL
	cfg.Rate = 0
	cfg.Retries = 3
	c := shodanidb.NewClient(cfg)

	_, err := c.Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if hits != 3 {
		t.Errorf("server saw %d hits, want 3", hits)
	}
}
