# tls-chain-printer

A small Go CLI for learning how TLS certificate chains look in practice. It connects to a host, prints each certificate in the chain, and shows how many days are left before expiry.

## Why this exists

When a certificate expires, the error often mentions a hostname or a chain position. This tool keeps the output simple enough to read in a terminal and compare with `openssl s_client`.

## What it does

- Connects with TLS 1.2 or newer and uses the system trust store.
- Prints the leaf first, then intermediates, with subject, issuer, expiry date, days left, and CA flag.
- Accepts `host` or `host:port`; port defaults to `443`.
- Supports `-json` for a structured view and `-timeout` for slow networks.
- Fails with a non-zero exit code on parse, dial, or handshake errors.

## Usage

```sh
go run . example.org:443
```

```text
Target: example.org:443
TLS: TLS 1.3 / TLS_AES_128_GCM_SHA256

#  SUBJECT              ISSUER               EXPIRES     DAYS  CA
1  CN=example.org       CN=R11              2025-11-02  64    false
2  CN=R11               CN=ISRG Root X1     2027-03-12  561   true
```

Use JSON when you want to pipe the result:

```sh
go run . -json example.org:443
```

## Edge cases

- An empty target or a URL with `https://` is rejected before dialing.
- IPv6 addresses must be bracketed, for example `[2001:db8::1]:443`.
- Private or expired certificates are still printed if the handshake reaches them; verification errors are reported by Go's TLS stack.
- Servers can send chains in different orders, so treat the index as display order only.
- JSON timestamps use RFC 3339, so the output is easy to feed into other tools.

## Tests

```sh
go test ./...
```

The tests cover target parsing, day calculation, and table output. No network access is needed.
