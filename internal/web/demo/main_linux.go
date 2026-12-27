//go:build linux

// Command demo runs the signed-in Privacy Center with a made-up Identity server
// that lets anyone pick a made-up person. It exists for browser tests and local
// viewing. With "relay" as second argument it also has a made-up GoreeCloud Relay
// with connections for alex and none for blair. It listens on 127.0.0.1 only and
// deletes its choices on exit.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/relay"
	"github.com/GoreeCloud/goreeshield/internal/relay/relaytest"
	"github.com/GoreeCloud/goreeshield/internal/web"
	"github.com/GoreeCloud/goreeshield/internal/webui"
)

type process struct{ cleanup []func() }

func (*process) Helper()            {}
func (*process) Fatal(v ...any)     { panic(fmt.Sprint(v...)) }
func (p *process) Cleanup(f func()) { p.cleanup = append(p.cleanup, f) }

func run() error {
	withRelay := len(os.Args) == 3 && os.Args[2] == "relay"
	if len(os.Args) != 2 && !withRelay {
		return errors.New("usage: demo <built page folder> [relay]")
	}
	files, err := webui.Load(os.Args[1])
	if err != nil {
		return err
	}
	folder, err := os.MkdirTemp("", "goreeshield-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := &process{}
	defer func() {
		for _, f := range p.cleanup {
			f()
		}
	}()
	issuer := issuertest.New(p)
	var handler http.Handler
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	address := "https://" + site.Listener.Addr().String()
	config := web.Config{PublicURL: address, Issuer: issuer.Space("personal"), ClientID: issuertest.WebApp,
		ClientKey: issuer.WebKey, APIKey: issuer.APIKey, Instance: "demo", Directory: filepath.Join(folder, "choices"),
		RootCAs: issuer.Roots(), Files: files}
	if withRelay {
		other := relaytest.New(p, func(token, scope string) (string, bool) { return issuer.Person(token, relay.Audience, scope) })
		other.Sample(issuertest.People["alex"])
		config.RelayURL, config.RelayCAs = other.URL, other.Roots()
	}
	if handler, err = web.New(ctx, config); err != nil {
		return err
	}
	site.StartTLS()
	defer site.Close()
	fmt.Println(address)
	<-ctx.Done()
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demo: "+err.Error())
		os.Exit(1)
	}
}
