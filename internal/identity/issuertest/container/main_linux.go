//go:build linux

// Command container runs the made-up Identity for deploy/rehearse.py. Anyone can
// be anyone there, so never run it on a network that real people or services use.
package main

import (
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
)

type process struct{}

func (process) Helper()        {}
func (process) Fatal(v ...any) { fmt.Fprintln(os.Stderr, v...); os.Exit(1) }
func (process) Cleanup(func()) {}

func main() {
	if len(os.Args) != 2 {
		process{}.Fatal("usage: container <folder with registered public keys>")
	}
	l, err := net.Listen("tcp4", ":8443")
	if err != nil {
		process{}.Fatal(err)
	}
	issuer := issuertest.NewAt(process{}, l, "https://example.com:8443")
	fmt.Print(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw})))
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGTERM)
	for s := range signals {
		switch s {
		case syscall.SIGHUP: // read the registered keys again
			for _, client := range []string{issuertest.WebApp, "shield-api"} {
				raw, err := os.ReadFile(filepath.Join(os.Args[1], client+".json"))
				if err != nil {
					process{}.Fatal(err)
				}
				issuer.RegisterPublic(process{}, client, raw)
			}
			fmt.Println("registered")
		case syscall.SIGUSR1:
			issuer.SetDown(true)
			fmt.Println("down")
		case syscall.SIGUSR2:
			issuer.SetDown(false)
			fmt.Println("up")
		default:
			return
		}
	}
}
