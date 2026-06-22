package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 8*time.Second, "dial and handshake timeout")
	asJSON := fs.Bool("json", false, "write the chain as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: chain [flags] host[:port]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	target := fs.Arg(0)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	chain, err := fetchChain(ctx, target, *timeout)
	if err != nil {
		fmt.Fprintf(stderr, "chain: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(chain); err != nil {
			fmt.Fprintf(stderr, "chain: encode json: %v\n", err)
			return 1
		}
		return 0
	}
	if err := formatChain(stdout, chain); err != nil {
		fmt.Fprintf(stderr, "chain: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
