//go:build linux

// Command goreeshield-web serves the Privacy Center behind GoreeCloud Identity
// sign-in. Development only: see docs/signed-in-privacy-center.md.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
	"github.com/GoreeCloud/goreeshield/internal/web"
	"github.com/GoreeCloud/goreeshield/internal/webui"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

// settings has no defaults. A missing or unknown field stops the service, so it
// can never fall back to somebody else's server.
type settings struct {
	PublicURL      string `json:"public_url"`
	Listen         string `json:"listen"`
	TLSCertificate string `json:"tls_certificate"`
	TLSKey         string `json:"tls_key"`
	Issuer         string `json:"issuer"`
	IssuerCA       string `json:"issuer_ca"` // optional
	ClientID       string `json:"client_id"`
	ClientKeyFile  string `json:"client_key_file"`
	APIKeyFile     string `json:"api_key_file"`
	Instance       string `json:"instance"`
	DataDirectory  string `json:"data_directory"`
	Assets         string `json:"assets"`
	// Optional: services that may ask about a purpose, and which purposes.
	Services map[string][]string `json:"services"`
}

func readFile(path string, private bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("use absolute file paths")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s", filepath.Base(path))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if private && (!ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("%s must be readable only by this account", filepath.Base(path))
	}
	b, err := io.ReadAll(io.LimitReader(f, 64*1024+1))
	if err != nil || len(b) > 64*1024 {
		return nil, fmt.Errorf("%s is too large", filepath.Base(path))
	}
	return b, nil
}

func clientKey(path string) (*accesstoken.ClientKey, error) {
	if _, err := readFile(path, true); err != nil {
		return nil, err
	}
	key, err := accesstoken.LoadClientKey(path)
	if err != nil {
		return nil, fmt.Errorf("%s is not a P-256 key made by client-key", filepath.Base(path))
	}
	return key, nil
}

func load(path string) (settings, web.Config, error) {
	var s settings
	raw, err := readFile(path, false)
	if err != nil {
		return s, web.Config{}, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if choices.ValidateUniqueJSON(raw) != nil || dec.Decode(&s) != nil {
		return s, web.Config{}, errors.New("the settings file has unknown, repeated or invalid fields")
	}
	for name, value := range map[string]string{"public_url": s.PublicURL, "listen": s.Listen, "tls_certificate": s.TLSCertificate, "tls_key": s.TLSKey,
		"issuer": s.Issuer, "client_id": s.ClientID, "client_key_file": s.ClientKeyFile, "api_key_file": s.APIKeyFile,
		"instance": s.Instance, "data_directory": s.DataDirectory, "assets": s.Assets} {
		if value == "" {
			return s, web.Config{}, fmt.Errorf("the settings file does not set %s", name)
		}
	}
	// Naming an address is a deliberate choice; "every address" is not one.
	host, _, err := net.SplitHostPort(s.Listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || ip.IsUnspecified() {
		return s, web.Config{}, errors.New("listen must name one IP address and port")
	}
	c := web.Config{PublicURL: s.PublicURL, Issuer: s.Issuer, ClientID: s.ClientID, Instance: s.Instance, Directory: s.DataDirectory, Services: s.Services}
	if c.ClientKey, err = clientKey(s.ClientKeyFile); err != nil {
		return s, web.Config{}, err
	}
	if c.APIKey, err = clientKey(s.APIKeyFile); err != nil {
		return s, web.Config{}, err
	}
	if c.ClientKey.String() == c.APIKey.String() {
		return s, web.Config{}, errors.New("client_key_file and api_key_file must hold different keys")
	}
	if s.IssuerCA != "" {
		pem, err := readFile(s.IssuerCA, false)
		c.RootCAs = x509.NewCertPool()
		if err != nil || !c.RootCAs.AppendCertsFromPEM(pem) {
			return s, web.Config{}, errors.New("issuer_ca is not a certificate file")
		}
	}
	if c.Files, err = webui.Load(s.Assets); err != nil {
		return s, web.Config{}, errors.New("assets is not a built page folder")
	}
	return s, c, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("goreeshield-web", flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("config", "", "absolute path of the settings file")
	backup := flags.String("restore", "", "copy choices from this backup folder into the empty data folder, all turned off, then stop")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("--config is required")
	}
	s, c, err := load(*path)
	if err != nil {
		return err
	}
	if *backup != "" {
		people, err := scoped.Directory{Root: s.DataDirectory}.Restore(*backup, time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Restored choices for %d people. Every optional purpose is off until they allow it again.\n", people)
		return nil
	}
	if _, err := readFile(s.TLSKey, true); err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(s.TLSCertificate, s.TLSKey)
	if err != nil {
		return errors.New("the TLS certificate and key do not work together")
	}
	starting, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	handler, err := web.New(starting, c)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return errListen
	}
	server := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 * 1024}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	fmt.Fprintf(out, "Privacy Center: %s\n", s.PublicURL)
	select {
	case <-done:
		return errStopped
	case <-ctx.Done():
		stopping, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(stopping)
	}
}

var (
	errListen  = errors.New("cannot listen on the configured address")
	errStopped = errors.New("the service stopped unexpectedly")
)

// exitCode tells a service manager whether trying again can help. 78 is the
// usual code for a configuration problem, which needs a person.
func exitCode(err error) int {
	if errors.Is(err, web.ErrIdentity) || errors.Is(err, errListen) || errors.Is(err, errStopped) {
		return 1
	}
	return 78
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "goreeshield-web: "+err.Error())
		os.Exit(exitCode(err))
	}
}
