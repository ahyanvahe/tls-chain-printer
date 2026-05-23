package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantHost    string
		wantPort    string
		wantAddress string
		wantErr     bool
	}{
		{"host only", "example.org", "example.org", "443", "example.org:443", false},
		{"host and port", "example.org:8443", "example.org", "8443", "example.org:8443", false},
		{"bracketed ipv6", "[2001:db8::1]:443", "2001:db8::1", "443", "[2001:db8::1]:443", false},
		{"empty", "", "", "", "", true},
		{"url", "https://example.org", "", "", "", true},
		{"bare ipv6", "2001:db8::1", "", "", "", true},
		{"missing port", "example.org:", "", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, address, err := parseTarget(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseTarget(%q) expected an error", tt.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseTarget(%q): %v", tt.input, err)
			}
			if host != tt.wantHost || port != tt.wantPort || address != tt.wantAddress {
				t.Fatalf("parseTarget(%q) = %q, %q, %q; want %q, %q, %q", tt.input, host, port, address, tt.wantHost, tt.wantPort, tt.wantAddress)
			}
		})
	}
}

func TestInspectCertificate(t *testing.T) {
	now := time.Date(2025, time.January, 1, 12, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "leaf.example"},
		Issuer:    pkix.Name{CommonName: "root.example"},
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(72*time.Hour + 3*time.Hour),
		DNSNames:  []string{"leaf.example", "www.leaf.example"},
		IsCA:      false,
	}
	link := inspectCertificate(2, cert, now)
	if link.Index != 2 {
		t.Fatalf("Index = %d, want 2", link.Index)
	}
	if link.DaysLeft != 3 {
		t.Fatalf("DaysLeft = %d, want 3", link.DaysLeft)
	}
	if link.Subject != "CN=leaf.example" {
		t.Fatalf("Subject = %q", link.Subject)
	}
	if link.Issuer != "CN=root.example" {
		t.Fatalf("Issuer = %q", link.Issuer)
	}
	if len(link.DNSNames) != 2 {
		t.Fatalf("DNSNames = %v", link.DNSNames)
	}
	if link.IsCA {
		t.Fatal("IsCA = true, want false")
	}
}

func TestFormatChain(t *testing.T) {
	now := time.Date(2025, time.January, 1, 12, 0, 0, 0, time.UTC)
	chain := &Chain{
		Target:      "example.org:443",
		Address:     "example.org:443",
		FetchedAt:   now,
		TLSVersion:  "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256",
		Links: []Link{
			{Index: 1, Subject: "CN=leaf", Issuer: "CN=root", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), DaysLeft: 1, IsCA: false},
			{Index: 2, Subject: "CN=root", Issuer: "CN=root", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), DaysLeft: 2, IsCA: true},
		},
	}
	var buf bytes.Buffer
	if err := formatChain(&buf, chain); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Target: example.org:443", "TLS: TLS 1.3 / TLS_AES_128_GCM_SHA256", "SUBJECT", "CN=leaf", "CN=root", "true"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q: %s", want, out)
		}
	}
}

func TestRunUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("run(nil) code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "usage: chain") {
		t.Errorf("usage missing from stderr: %s", stderr.String())
	}
}

func TestRunRejectsURL(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"https://example.org"}, &stdout, &stderr); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "target must be host") {
		t.Errorf("stderr = %s", stderr.String())
	}
}
