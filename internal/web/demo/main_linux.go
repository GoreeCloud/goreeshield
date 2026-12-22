//go:build linux

// Command demo runs the signed-in Privacy Center with a made-up Identity server
// that lets anyone pick a made-up person. It exists for browser tests and local
// viewing. It listens on 127.0.0.1 only and deletes its choices on exit.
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
	"github.com/GoreeCloud/goreeshield/internal/web"
	"github.com/GoreeCloud/goreeshield/internal/webui"
)

type process struct{ cleanup []func() }

func (*process) Helper()            {}
func (*process) Fatal(v ...any)     { panic(fmt.Sprint(v...)) }
func (p *process) Cleanup(f func()) { p.cleanup = append(p.cleanup, f) }

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: demo <built page folder>")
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
	handler, err = web.New(ctx, web.Config{PublicURL: address, Issuer: issuer.Space("personal"), ClientID: issuertest.WebApp,
		ClientSecret: issuertest.WebSecret, APISecret: issuertest.Secret, Instance: "demo", Directory: filepath.Join(folder, "choices"),
		RootCAs: issuer.Roots(), Files: files})
	if err != nil {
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
