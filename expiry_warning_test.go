package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"
)

func TestInspectExpiredCertificate(t *testing.T) {
	now := time.Date(2025, time.June, 1, 0, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "old.example"},
		Issuer:    pkix.Name{CommonName: "root.example"},
		NotBefore: now.Add(-48 * time.Hour),
		NotAfter:  now.Add(-24 * time.Hour),
	}
	link := inspectCertificate(1, cert, now)
	if link.DaysLeft >= 0 {
		t.Fatalf("DaysLeft = %d, want a negative value", link.DaysLeft)
	}
}
