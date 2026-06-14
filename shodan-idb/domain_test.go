package shodanidb

import "testing"

func TestDomainInfo(t *testing.T) {
	info := Domain{}.Info()
	if info.Scheme != "shodan" {
		t.Errorf("Scheme = %q, want shodan", info.Scheme)
	}
	if len(info.Hosts) == 0 || info.Hosts[0] != Host {
		t.Errorf("Hosts = %v, want [%s]", info.Hosts, Host)
	}
	if info.Identity.Binary != "shodan" {
		t.Errorf("Identity.Binary = %q, want shodan", info.Identity.Binary)
	}
}

func TestClassify(t *testing.T) {
	typ, id, err := Domain{}.Classify("8.8.8.8")
	if err != nil {
		t.Fatalf("Classify error: %v", err)
	}
	if typ != "ip" {
		t.Errorf("typ = %q, want ip", typ)
	}
	if id != "8.8.8.8" {
		t.Errorf("id = %q, want 8.8.8.8", id)
	}
}

func TestClassifyEmpty(t *testing.T) {
	_, _, err := Domain{}.Classify("")
	if err == nil {
		t.Error("expected error for empty input")
	}
}

func TestClassifyInvalidIP(t *testing.T) {
	_, _, err := Domain{}.Classify("notanip")
	if err == nil {
		t.Error("expected error for non-IP input")
	}
}

func TestLocate(t *testing.T) {
	got, err := Domain{}.Locate("ip", "8.8.8.8")
	if err != nil {
		t.Fatalf("Locate error: %v", err)
	}
	want := "https://internetdb.shodan.io/8.8.8.8"
	if got != want {
		t.Errorf("Locate = %q, want %q", got, want)
	}
}

func TestLocateUnknownType(t *testing.T) {
	_, err := Domain{}.Locate("unknown", "foo")
	if err == nil {
		t.Error("expected error for unknown resource type")
	}
}

func TestParseIPs(t *testing.T) {
	got := parseIPs("8.8.8.8,1.1.1.1, 208.67.222.222")
	if len(got) != 3 {
		t.Errorf("len = %d, want 3: %v", len(got), got)
	}
	if got[0] != "8.8.8.8" {
		t.Errorf("got[0] = %q", got[0])
	}
	if got[2] != "208.67.222.222" {
		t.Errorf("got[2] = %q", got[2])
	}
}
