// secstoreapp serves the secstorechain ABCI application over a
// socket, the way 9mint's kvstore demo does:
//
//	secstoreapp -addr tcp://127.0.0.1:26658 -home /var/db/secstorechain
//	9mint node --home ... --proxy_app tcp://127.0.0.1:26658
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/tendermint/tendermint/abci/server"
	"github.com/tendermint/tendermint/libs/log"

	"secstorechain/app"
)

func main() {
	addr := flag.String("addr", "tcp://127.0.0.1:26658", "ABCI listen address")
	home := flag.String("home", "", "state directory (default: in-memory)")
	devices := flag.String("devices", "", "file of hex device pubkeys to enroll (one per line)")
	extensions := flag.String("did-extensions", "", "path to did-extensions.json")
	printHash := flag.Bool("print-did-extensions-hash", false, "print the canonical DID-extension hash and exit")
	flag.Parse()

	var cfg *app.DIDExtensions
	if *extensions != "" {
		var err error
		cfg, err = app.LoadDIDExtensions(*extensions)
		if err != nil {
			fatal(err)
		}
		if *printHash {
			fmt.Println(cfg.Hash())
			return
		}
	}
	a, err := app.NewWithDIDExtensions(*home, cfg)
	if err != nil {
		fatal(err)
	}
	if *devices != "" {
		b, err := os.ReadFile(*devices)
		if err != nil {
			fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := a.Enroll(line); err != nil {
				fatal(fmt.Errorf("enroll %s: %w", line, err))
			}
		}
	}
	srv, err := server.NewServer(*addr, "socket", a)
	if err != nil {
		fatal(err)
	}
	srv.SetLogger(log.NewTMLogger(log.NewSyncWriter(os.Stdout)))
	if err := srv.Start(); err != nil {
		fatal(err)
	}
	defer srv.Stop()
	fmt.Println("secstoreapp ABCI listening on", *addr)
	select {}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "secstoreapp:", err)
	os.Exit(1)
}
