// Package shodanidb exposes the Shodan InternetDB API as a kit Domain driver.
// A multi-domain host (ant) enables it with a single blank import:
//
//	import _ "github.com/tamnd/shodan-idb-cli/shodan-idb"
//
// The same Domain also builds the standalone shodan binary (see cli/root.go),
// so the binary and a host share one source of truth.
package shodanidb

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/tamnd/any-cli/kit"
	"github.com/tamnd/any-cli/kit/errs"
)

func init() { kit.Register(Domain{}) }

// Domain is the shodan-idb driver.
type Domain struct{}

// Info describes the scheme, the hostnames a pasted link is matched against,
// and the identity reused for the binary's help and version.
func (Domain) Info() kit.DomainInfo {
	return kit.DomainInfo{
		Scheme: "shodan",
		Hosts:  []string{Host},
		Identity: kit.Identity{
			Binary: "shodan",
			Short:  "Shodan InternetDB — open port and vuln data for any IP",
			Long: `shodan fetches open ports, hostnames, tags, CPEs, and known CVEs
for any IP address from the Shodan InternetDB API. No API key required.`,
			Site: Host,
			Repo: "https://github.com/tamnd/shodan-idb-cli",
		},
	}
}

// Register installs the client factory and every operation onto app.
func (Domain) Register(app *kit.App) {
	app.SetClient(newClient)

	kit.Handle(app, kit.OpMeta{
		Name:    "lookup",
		Group:   "read",
		Single:  true,
		Summary: "Fetch IP intelligence for a single IP address",
	}, lookupOp)

	kit.Handle(app, kit.OpMeta{
		Name:    "batch",
		Group:   "read",
		List:    true,
		Summary: "Fetch IP intelligence for multiple IP addresses",
	}, batchOp)
}

// newClient builds the client from host-resolved config.
func newClient(_ context.Context, cfg kit.Config) (any, error) {
	c := DefaultConfig()
	if cfg.UserAgent != "" {
		c.UserAgent = cfg.UserAgent
	}
	if cfg.Rate > 0 {
		c.Rate = cfg.Rate
	}
	if cfg.Retries > 0 {
		c.Retries = cfg.Retries
	}
	if cfg.Timeout > 0 {
		c.Timeout = cfg.Timeout
	}
	return NewClient(c), nil
}

// --- inputs ---

type lookupInput struct {
	IP     string  `kit:"flag,inherit" help:"IP address to look up"`
	Client *Client `kit:"inject"`
}

type batchInput struct {
	IPs    string  `kit:"flag,inherit" help:"comma-separated IP addresses e.g. \"8.8.8.8,1.1.1.1\""`
	Client *Client `kit:"inject"`
}

// --- handlers ---

func lookupOp(ctx context.Context, in lookupInput, emit func(*IPInfo) error) error {
	info, err := in.Client.Lookup(ctx, in.IP)
	if err != nil {
		return err
	}
	return emit(info)
}

func batchOp(ctx context.Context, in batchInput, emit func(*IPInfo) error) error {
	ips := parseIPs(in.IPs)
	if len(ips) == 0 {
		return errs.Usage("--ips must contain at least one IP address")
	}
	results, err := in.Client.Batch(ctx, ips)
	if err != nil {
		return err
	}
	for i := range results {
		if err := emit(&results[i]); err != nil {
			return err
		}
	}
	return nil
}

// parseIPs splits a comma-separated IP string, trimming spaces.
func parseIPs(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		ip := strings.TrimSpace(part)
		if ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

// --- Resolver ---

// Classify validates an IP address input and returns type "ip" and the IP as id.
func (Domain) Classify(input string) (uriType, id string, err error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", "", errs.Usage("empty shodan reference")
	}
	if net.ParseIP(input) == nil {
		return "", "", errs.Usage("not a valid IP address: %q", input)
	}
	return "ip", input, nil
}

// Locate returns the live https URL for a (type, id).
func (Domain) Locate(uriType, id string) (string, error) {
	switch uriType {
	case "ip":
		return fmt.Sprintf("https://internetdb.shodan.io/%s", id), nil
	default:
		return "", errs.Usage("shodan has no resource type %q", uriType)
	}
}
