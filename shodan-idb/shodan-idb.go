// Package shodanidb is the library behind the shodan command line:
// the HTTP client, request shaping, and the typed data models for the Shodan
// InternetDB API (internetdb.shodan.io).
//
// No API key required. The API is public and free.
// The Client sets a real User-Agent, paces requests to stay polite, and
// retries transient failures (429 and 5xx). A 404 response (IP not in index)
// is returned as an empty IPInfo record, not an error.
package shodanidb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Host is the site this client talks to.
const Host = "internetdb.shodan.io"

// Config holds all tunable parameters for the Client.
type Config struct {
	BaseURL   string
	UserAgent string
	Rate      time.Duration
	Timeout   time.Duration
	Retries   int
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		BaseURL:   "https://internetdb.shodan.io",
		UserAgent: "shodan-cli/0.1.0 (github.com/tamnd/shodan-idb-cli)",
		Rate:      200 * time.Millisecond,
		Timeout:   30 * time.Second,
		Retries:   3,
	}
}

// Client talks to the Shodan InternetDB API over HTTP.
type Client struct {
	cfg  Config
	http *http.Client
	mu   sync.Mutex
	last time.Time
}

// NewClient returns a Client configured with cfg.
func NewClient(cfg Config) *Client {
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: cfg.Timeout},
	}
}

// Lookup fetches IP intelligence for a single IP address.
// A 404 response (IP not in the Shodan index) returns an IPInfo with just the
// IP set and all slice fields empty — it is not treated as an error.
func (c *Client) Lookup(ctx context.Context, ip string) (*IPInfo, error) {
	u := c.cfg.BaseURL + "/" + ip
	body, retry, notFound, err := c.doOnce(ctx, u)
	if notFound {
		return &IPInfo{IP: ip}, nil
	}
	if err != nil {
		if !retry {
			return nil, err
		}
		// retry loop for transient errors
		var lastErr error
		for attempt := 1; attempt <= c.cfg.Retries; attempt++ {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff(attempt)):
			}
			body, _, _, lastErr = c.doOnce(ctx, u)
			if lastErr == nil {
				break
			}
		}
		if lastErr != nil {
			return nil, fmt.Errorf("lookup %s: %w", ip, lastErr)
		}
	}

	var info IPInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("decode ip info: %w", err)
	}
	return &info, nil
}

// Batch fetches IP intelligence for multiple IP addresses sequentially.
func (c *Client) Batch(ctx context.Context, ips []string) ([]IPInfo, error) {
	out := make([]IPInfo, 0, len(ips))
	for _, ip := range ips {
		info, err := c.Lookup(ctx, ip)
		if err != nil {
			return nil, fmt.Errorf("batch lookup %s: %w", ip, err)
		}
		out = append(out, *info)
	}
	return out, nil
}

// doOnce performs one HTTP GET. It returns (body, retry, notFound, err).
// notFound is true when the server returns 404 — the caller should treat that
// as an empty result, not an error. retry is true for 429/5xx.
func (c *Client) doOnce(ctx context.Context, url string) (body []byte, retry bool, notFound bool, err error) {
	c.pace()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, false, err
	}
	req.Header.Set("User-Agent", c.cfg.UserAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, true, false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, false, true, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, true, false, fmt.Errorf("http %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, false, fmt.Errorf("http %d", resp.StatusCode)
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, true, false, err
	}
	return b, false, false, nil
}

func (c *Client) pace() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Rate <= 0 {
		return
	}
	if wait := c.cfg.Rate - time.Since(c.last); wait > 0 {
		time.Sleep(wait)
	}
	c.last = time.Now()
}

func backoff(attempt int) time.Duration {
	d := time.Duration(attempt) * 500 * time.Millisecond
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

// IPInfo is the structured data for a single IP from the Shodan InternetDB.
type IPInfo struct {
	IP        string   `json:"ip"`
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	Tags      []string `json:"tags"`
	CPEs      []string `json:"cpes"`
	Vulns     []string `json:"vulns"`
}
