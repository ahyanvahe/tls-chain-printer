package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"text/tabwriter"
	"time"
)

const defaultPort = "443"

type Link struct {
	Index     int       `json:"index"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	IsCA      bool      `json:"is_ca"`
	DNSNames  []string  `json:"dns_names,omitempty"`
}

type Chain struct {
	Target      string    `json:"target"`
	Address     string    `json:"address"`
	FetchedAt   time.Time `json:"fetched_at"`
	TLSVersion  string    `json:"tls_version"`
	CipherSuite string    `json:"cipher_suite"`
	Links       []Link    `json:"links"`
}

func parseTarget(raw string) (string, string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", errors.New("empty target")
	}
	if strings.Contains(raw, "://") {
		return "", "", "", fmt.Errorf("target must be host or host:port, got %q", raw)
	}
	host := raw
	port := defaultPort
	if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
		h, p, err := net.SplitHostPort(raw)
		if err != nil {
			return "", "", "", fmt.Errorf("invalid target %q: %w", raw, err)
		}
		host, port = h, p
	} else if strings.Count(raw, ":") > 1 {
		return "", "", "", fmt.Errorf("invalid target %q: bracket IPv6 addresses", raw)
	}
	if host == "" {
		return "", "", "", errors.New("missing host")
	}
	if port == "" {
		return "", "", "", errors.New("missing port")
	}
	return host, port, net.JoinHostPort(host, port), nil
}

func fetchChain(ctx context.Context, target string, timeout time.Duration) (*Chain, error) {
	host, _, address, err := parseTarget(target)
	if err != nil {
		return nil, err
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
	}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, errors.New("connection is not TLS")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("peer sent no certificates")
	}
	now := time.Now()
	links := make([]Link, 0, len(state.PeerCertificates))
	for i, cert := range state.PeerCertificates {
		links = append(links, inspectCertificate(i+1, cert, now))
	}
	return &Chain{
		Target:      target,
		Address:     address,
		FetchedAt:   now,
		TLSVersion:  tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		Links:       links,
	}, nil
}

func inspectCertificate(index int, cert *x509.Certificate, now time.Time) Link {
	days := int(cert.NotAfter.Sub(now).Hours() / 24)
	return Link{
		Index:     index,
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		DaysLeft:  days,
		IsCA:      cert.IsCA,
		DNSNames:  append([]string(nil), cert.DNSNames...),
	}
}

func formatChain(w io.Writer, c *Chain) error {
	if c == nil {
		return errors.New("nil chain")
	}
	if _, err := fmt.Fprintf(w, "Target: %s\nAddress: %s\nTLS: %s / %s\nFetched: %s\n\n", c.Target, c.Address, c.TLSVersion, c.CipherSuite, c.FetchedAt.Format(time.RFC3339)); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "#\tSUBJECT\tISSUER\tEXPIRES\tDAYS\tCA"); err != nil {
		return err
	}
	for _, link := range c.Links {
		if _, err := fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%t\n", link.Index, link.Subject, link.Issuer, link.NotAfter.Format("2006-01-02"), link.DaysLeft, link.IsCA); err != nil {
			return err
		}
	}
	return tw.Flush()
}
