//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

type files struct {
	t        *testing.T
	dir      string
	settings map[string]string
	roots    *x509.CertPool
}

func (f *files) write(name, body string, mode os.FileMode) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // the umask may have narrowed it
		f.t.Fatal(err)
	}
	return path
}

func (f *files) key(name string, key *accesstoken.ClientKey) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := key.Save(path); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func (f *files) config(s map[string]string) string {
	f.t.Helper()
	body, _ := json.Marshal(s)
	return f.write("settings.json", string(body), 0o600)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	return reserved.Addr().String()
}

func setup(t *testing.T) *files {
	t.Helper()
	issuer := issuertest.New(t)
	f := &files{t: t, dir: t.TempDir(), roots: x509.NewCertPool()}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	f.roots.AppendCertsFromPEM([]byte(block("CERTIFICATE", cert)))
	page := filepath.Join(f.dir, "page")
	if err := os.MkdirAll(filepath.Join(page, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("page/index.html", "<html>page</html>", 0o600)
	address := freeAddress(t)
	f.settings = map[string]string{
		"public_url": "https://" + address, "listen": address,
		"tls_certificate": f.write("site.crt", block("CERTIFICATE", cert), 0o644), "tls_key": f.write("site.key", block("PRIVATE KEY", private), 0o600),
		"issuer": issuer.Space("personal"), "issuer_ca": f.write("issuer.crt", block("CERTIFICATE", issuer.Certificate().Raw), 0o644),
		"client_id": issuertest.WebApp, "client_key_file": f.key("client.key", issuer.WebKey),
		"api_key_file": f.key("api.key", issuer.APIKey),
		"instance":     "home", "data_directory": filepath.Join(f.dir, "choices"), "assets": page,
	}
	return f
}

func TestServesOverTLSAndStops(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	out, in := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, []string{"--config", f.config(f.settings)}, in)
		_ = in.Close()
		done <- err
	}()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "Privacy Center: "+f.settings["public_url"]+"\n" {
		t.Fatal(line, err, <-done)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.roots}}}
	response, err := client.Get(f.settings["public_url"] + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != 200 || response.TLS.Version < tls.VersionTLS12 {
		t.Fatal(response.StatusCode)
	}
	client.CloseIdleConnections()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestIncompleteOrUnsafeSettingsStopTheService(t *testing.T) {
	f := setup(t)
	expect := func(name, path, message string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		err := run(ctx, []string{"--config", path}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), f.dir)) {
			t.Errorf("%s: message discloses a key or path", name)
		}
	}
	for name := range f.settings {
		if name == "issuer_ca" {
			continue // optional; without it the system roots apply
		}
		s := maps.Clone(f.settings)
		delete(s, name)
		expect("without "+name, f.config(s), "does not set "+name)
	}
	for name, tc := range map[string]struct{ field, value, message string }{
		"every address":     {"listen", "0.0.0.0:8443", "one IP address"},
		"every IPv6":        {"listen", "[::]:8443", "one IP address"},
		"unnamed address":   {"listen", ":8443", "one IP address"},
		"other site":        {"listen", "shield.example.org:8443", "one IP address"},
		"unknown name":      {"listen", "goreeshield-no-such-name:8443", "cannot listen"},
		"unknown setting":   {"debug", "true", "unknown"},
		"shared key file":   {"client_key_file", f.write("shared", "x", 0o644), "only by this account"},
		"not a key":         {"api_key_file", f.write("text", "not a key", 0o600), "not a P-256 key"},
		"one key for both":  {"api_key_file", f.settings["client_key_file"], "different keys"},
		"old setting":       {"client_secret_file", f.settings["client_key_file"], "unknown"},
		"missing key":       {"api_key_file", filepath.Join(f.dir, "absent"), "cannot open"},
		"relative key":      {"api_key_file", "api.key", "absolute"},
		"shared TLS key":    {"tls_key", f.write("open.key", "x", 0o644), "only by this account"},
		"wrong TLS key":     {"tls_key", f.write("wrong.key", "x", 0o600), "do not work together"},
		"not a certificate": {"issuer_ca", f.write("junk", "x", 0o600), "not a certificate"},
		"no page":           {"assets", f.dir, "built page"},
		"untrusted issuer":  {"issuer_ca", "", "Identity is unavailable"},
		"plain HTTP":        {"public_url", "http://" + f.settings["listen"], "configuration"},
	} {
		s := maps.Clone(f.settings)
		s[tc.field] = tc.value
		expect(name, f.config(s), tc.message)
	}
	link := filepath.Join(f.dir, "link")
	if err := os.Symlink(f.settings["client_key_file"], link); err != nil {
		t.Fatal(err)
	}
	s := maps.Clone(f.settings)
	s["client_key_file"] = link
	expect("linked key", f.config(s), "cannot open")
	services := func(value string) string {
		raw, err := os.ReadFile(f.config(f.settings))
		if err != nil {
			t.Fatal(err)
		}
		return f.write("services.json", strings.TrimSuffix(strings.TrimSpace(string(raw)), "}")+`,"services":`+value+"}", 0o600)
	}
	expect("unknown purpose for a service", services(`{"opensync-api":["private-name"]}`), "configuration")
	expect("service without a purpose", services(`{"opensync-api":[]}`), "configuration")
	expect("one purpose, not a list", services(`{"opensync-api":"demo-app-sync"}`), "invalid")
	expect("a receiving service that deletes", services(`{"opensync-api":["demo-app-sync"]},"deleters":{"relay-api":["demo-app-sync"]}`), "configuration")
	expect("a program without a purpose", services(`{},"deleters":{"opensync-cleanup":[]}`), "configuration")
	expect("repeated setting", f.write("twice.json", `{"instance":"a","Instance":"b"}`, 0o600), "repeated")
	if err := run(t.Context(), nil, io.Discard); err == nil {
		t.Error("started without settings")
	}
}

func TestCheckAsksTheRunningService(t *testing.T) {
	f := setup(t)
	path := f.config(f.settings)
	asking := []string{"--config", path, "--check"}
	if err := run(t.Context(), asking, io.Discard); !errors.Is(err, errNoAnswer) || exitCode(err) != 1 {
		t.Fatal("nothing is running yet", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	out, in := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, []string{"--config", path}, in)
		_ = in.Close()
		done <- err
	}()
	_, _ = bufio.NewReader(out).ReadString('\n')
	if err := run(t.Context(), asking, io.Discard); err != nil {
		t.Error(err)
	}
	// Another certificate means that something else answers there.
	s := maps.Clone(f.settings)
	s["tls_certificate"] = f.settings["issuer_ca"]
	if err := run(t.Context(), []string{"--config", f.config(s), "--check"}, io.Discard); !errors.Is(err, errNoAnswer) {
		t.Error("accepted another server's certificate", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestListenNameMustLeadToOneAddress(t *testing.T) {
	for listen, want := range map[string]string{"127.0.0.1:8443": "127.0.0.1:8443", "[::1]:8443": "[::1]:8443", "goreeshield-no-such-name:8443": ""} {
		got, err := (settings{Listen: listen}).address(t.Context())
		if got != want || (err == nil) != (want != "") {
			t.Error(listen, got, err)
		}
	}
	// The machine's own name leads to one address or to none, never to all.
	name, err := os.Hostname()
	if err != nil || !hostName.MatchString(name) {
		t.Skip("this machine has no plain name")
	}
	if got, err := (settings{Listen: name + ":8443"}).address(t.Context()); err == nil && (strings.HasPrefix(got, "0.0.0.0") || strings.HasPrefix(got, "[::]")) {
		t.Error("the name leads to every address", got)
	}
}

func TestNewKeyPrintsOnlyThePublicHalf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.key")
	var out strings.Builder
	if err := run(t.Context(), []string{"--new-key", path}, &out); err != nil {
		t.Fatal(err)
	}
	key, err := accesstoken.LoadClientKey(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := accesstoken.PublicKeys(key)
	if err != nil || strings.TrimSpace(out.String()) != string(want) {
		t.Fatal("printed something else than the public half", err)
	}
	for name, args := range map[string][]string{
		"an existing file": {"--new-key", path}, "a relative path": {"--new-key", "client.key"},
		"with settings": {"--new-key", path + "2", "--config", path}, "two actions": {"--config", path, "--check", "--restore", path},
	} {
		if run(t.Context(), args, io.Discard) == nil {
			t.Error("accepted", name)
		}
	}
	if again, err := accesstoken.LoadClientKey(path); err != nil || again.String() != key.String() {
		t.Error("replaced an existing key", err)
	}
}

func TestExitCodeSaysWhetherToRetry(t *testing.T) {
	f := setup(t)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = gone.Close()
	for name, tc := range map[string]struct {
		field, value string
		want         int
	}{
		"address in use":   {"listen", busy.Addr().String(), 1},
		"Identity is down": {"issuer", "https://" + gone.Addr().String() + "/realms/personal", 1},
		"bad address":      {"listen", "0.0.0.0:1", 78},
		"bad issuer":       {"issuer", "http://127.0.0.1/realms/personal", 78},
		"missing key":      {"api_key_file", filepath.Join(f.dir, "absent"), 78},
	} {
		s := maps.Clone(f.settings)
		s[tc.field] = tc.value
		err := run(t.Context(), []string{"--config", f.config(s)}, io.Discard)
		if err == nil || exitCode(err) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if exitCode(scoped.ErrPutBack) != 78 {
		t.Error("a folder that was put back would be retried")
	}
}

func TestRestoreThenStart(t *testing.T) {
	f := setup(t)
	startOnce := func(s map[string]string) error {
		ctx, cancel := context.WithCancel(t.Context())
		out, in := io.Pipe()
		done := make(chan error, 1)
		go func() {
			err := run(ctx, []string{"--config", f.config(s)}, in)
			_ = in.Close()
			done <- err
		}()
		_, _ = bufio.NewReader(out).ReadString('\n')
		cancel()
		return <-done
	}
	// Another program can take a free port before the service listens on it.
	start := func(s map[string]string) error {
		s = maps.Clone(s)
		for range 5 {
			s["listen"] = freeAddress(t)
			s["public_url"] = "https://" + s["listen"]
			if err := startOnce(s); !errors.Is(err, errListen) {
				return err
			}
		}
		return errListen
	}
	if err := start(f.settings); err != nil {
		t.Fatal(err)
	}
	name := "instance-" + strings.Repeat("a", 64) + ".json"
	f.write("choices/"+name, `{"schema_version":1,"revision":1,"choices":{"demo-local-metrics":{"granted":true,"notice_version":"1","changed_at":"2026-12-01T00:00:00Z","revision":1}}}`, 0o600)
	backup := filepath.Join(f.dir, "backup")
	if err := os.CopyFS(backup, os.DirFS(f.settings["data_directory"])); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backup, 0o700); err != nil { // CopyFS follows the umask
		t.Fatal(err)
	}
	s := maps.Clone(f.settings)
	s["data_directory"] = backup
	if err := start(s); err == nil || !strings.Contains(err.Error(), "--restore") {
		t.Fatal("the service started on a backup", err)
	}
	s["data_directory"] = filepath.Join(f.dir, "restored")
	var out strings.Builder
	if err := run(t.Context(), []string{"--config", f.config(s), "--restore", backup}, &out); err != nil || !strings.Contains(out.String(), "for 1 people") {
		t.Fatal(out.String(), err)
	}
	body, err := os.ReadFile(filepath.Join(s["data_directory"], name))
	if err != nil || strings.Contains(string(body), `"granted": true`) {
		t.Fatal("restore turned a choice on", err)
	}
	if err := start(s); err != nil {
		t.Fatal(err)
	}
}
