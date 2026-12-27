//go:build linux

package web

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/relay"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

// engine is a disposable copy of the engine behind GoreeCloud Identity. It keeps
// its data in memory, listens only on this machine and holds made-up people.
type engine struct {
	t            *testing.T
	base, secret string
	client       *http.Client
	certificate  *x509.Certificate
}

func (e *engine) do(method, address string, body io.Reader, headers map[string]string, want int, out any) {
	e.t.Helper()
	r, err := http.NewRequest(method, address, body)
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	response, err := e.client.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode != want {
		e.t.Fatalf("%s %s: %d, want %d: %.300s", method, r.URL.Path, response.StatusCode, want, raw)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		e.t.Fatal("unreadable answer from", r.URL.Path)
	}
}

// admin changes the disposable realm as its administrator.
func (e *engine) admin(method, path string, want int, body, out any) {
	e.t.Helper()
	var token struct {
		Access string `json:"access_token"`
	}
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"synthetic-admin"}, "password": {e.secret}}
	e.do("POST", e.base+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 200, &token)
	raw, _ := json.Marshal(body)
	e.do(method, e.base+"/admin/realms"+path, bytes.NewReader(raw), map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + token.Access}, want, out)
}

func startEngine(t *testing.T, r *realRelay) *engine {
	t.Helper()
	files := filepath.Join(r.dir, "engine")
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	if err := os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &engine{t: t, secret: hex.EncodeToString(secret)}
	public, private := newCertificate(t)
	block, _ := pem.Decode(public)
	var err error
	if e.certificate, err = x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatal(err)
	}
	r.put("engine/tls.crt", public)
	r.put("engine/tls.key", private)
	r.put("engine/env", []byte("KC_BOOTSTRAP_ADMIN_USERNAME=synthetic-admin\nKC_BOOTSTRAP_ADMIN_PASSWORD="+e.secret+"\n"))
	roots := x509.NewCertPool()
	roots.AddCert(e.certificate)
	e.client = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	id := r.docker("", "run", "-d", "--user", strconv.Itoa(os.Getuid())+":0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "1500m", "--cpus", "2", "--pids-limit", "512",
		"-p", "127.0.0.1::8443", "--env-file", filepath.Join(files, "env"), "-v", files+":/tls:ro", os.Getenv("GOREESHIELD_IDENTITY_IMAGE"), "start-dev", "--db=dev-mem",
		"--http-enabled=false", "--http-host=0.0.0.0", "--https-certificate-file=/tls/tls.crt", "--https-certificate-key-file=/tls/tls.key")
	t.Cleanup(func() { r.docker("", "rm", "-f", "-v", id) })
	_, port, _ := strings.Cut(r.docker("", "port", id, "8443/tcp"), ":")
	e.base = "https://localhost:" + port
	eventually(t, "the Identity engine", func() bool {
		response, err := e.client.Get(e.base + "/realms/master")
		if err != nil {
			if state := r.docker("", "inspect", "-f", "{{.State.Running}}", id); state != "true" {
				t.Fatal(r.docker("", "logs", "--tail", "20", id))
			}
			time.Sleep(time.Second)
			return false
		}
		response.Body.Close()
		return response.StatusCode == http.StatusOK
	})
	return e
}

var action = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

// signedInWithPassword uses the engine's own page.
func (f *fixture) signedInWithPassword(person, password string) *browser {
	f.t.Helper()
	b := f.browser()
	_, page := b.send("GET", b.start(false), "", nil)
	form := action.FindStringSubmatch(page)
	if form == nil {
		f.t.Fatal("no sign-in form")
	}
	response, _ := b.send("POST", html.UnescapeString(form[1]), url.Values{"username": {person}, "password": {password}}.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if response.StatusCode != http.StatusFound {
		f.t.Fatal("the engine refused the sign-in", response.StatusCode)
	}
	b.follow(response.Header.Get("Location"), "/")
	if b.session().Mode != "signed-in" {
		f.t.Fatal("not signed in")
	}
	return b
}

// TestWithTheRealRelayAndIdentity runs the whole path with real sign-ins and the
// records that Identity's own generator prints (testdata/identity.json).
func TestWithTheRealRelayAndIdentity(t *testing.T) {
	if os.Getenv("GOREESHIELD_IDENTITY_IMAGE") == "" {
		t.Skip("set GOREESHIELD_IDENTITY_IMAGE to an Identity or Keycloak image")
	}
	f, r := setup(t), newRelay(t)
	e := startEngine(t, r)
	f.engine = e.certificate
	type object = map[string]any
	var records struct{ Apis, Scopes, Apps []object }
	raw, err := os.ReadFile("testdata/identity.json")
	if err == nil {
		err = json.Unmarshal(raw, &records)
	}
	if err != nil {
		t.Fatal(err)
	}
	users := []object{}
	for _, name := range []string{"alex", "blair"} {
		users = append(users, object{"username": name, "enabled": true, "email": name + "@example.invalid", "emailVerified": true, "firstName": "Made", "lastName": "Up",
			"credentials": []object{{"type": "password", "value": e.secret + name, "temporary": false}}})
	}
	// Each refresh token works once, as in Identity.
	e.admin("POST", "", 201, object{"realm": "family", "enabled": true, "registrationAllowed": false, "revokeRefreshToken": true, "refreshTokenMaxReuse": 0, "users": users}, nil)
	keys := map[string]*accesstoken.ClientKey{}
	for _, client := range append(records.Apis, records.Apps...) {
		id := client["clientId"].(string)
		keys[id] = issuertest.NewKey(t)
		public, err := accesstoken.PublicKeys(keys[id])
		if err != nil {
			t.Fatal(err)
		}
		client["attributes"].(object)["jwks.string"], client["enabled"] = string(public), true
	}
	for _, scope := range records.Scopes {
		e.admin("POST", "/family/client-scopes", 201, scope, nil)
	}
	for _, api := range records.Apis {
		e.admin("POST", "/family/clients", 201, api, nil)
	}
	app := records.Apps[0]
	app["redirectUris"] = []string{f.site.URL + "/callback"}
	e.admin("POST", "/family/clients", 201, app, nil)
	var found []object
	e.admin("GET", "/family/users?exact=true&username=alex", 200, nil, &found)
	account := found[0]
	alexID := account["id"].(string)

	issuer := e.base + "/realms/family"
	r.start(issuer, e.certificate, keys[relay.Audience])
	c := f.config()
	c.Issuer, c.ClientKey, c.APIKey, c.RootCAs = issuer, keys["shield-web"], keys["shield-api"], x509.NewCertPool()
	c.RootCAs.AddCert(e.certificate)
	c.RelayURL, c.RelayCAs = r.url, r.roots
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	s.store.now = func() time.Time { return time.Now().Add(f.clock) }
	f.server = s
	r.offer(alexID)

	alex, blair := f.signedInWithPassword("alex", e.secret+"alex"), f.signedInWithPassword("blair", e.secret+"blair")
	alex.allow(metrics)
	p := alex.connections("GET", "connections", "")
	if len(p.Connections) != 1 || p.Connections[0].Allowed || p.Connections[0].App != "Photos" {
		t.Fatal(p)
	}
	blair.api(409, "POST", "connections", choose(p.Connections[0], true))
	if p := blair.connections("GET", "connections", ""); len(p.Connections) != 0 || r.consent() != "f" {
		t.Fatal("blair sees or decides for alex", p)
	}
	if p = alex.connections("POST", "connections", choose(p.Connections[0], true)); !p.Connections[0].Allowed || r.consent() != "t" {
		t.Fatal(p)
	}
	alex.allowed(metrics)

	// Tokens that end at once: each call renews the right one, over and over.
	var clients []object
	e.admin("GET", "/family/clients?clientId=shield-web", 200, nil, &clients)
	app["attributes"].(object)["access.token.lifespan"] = "10"
	e.admin("PUT", "/family/clients/"+clients[0]["id"].(string), 204, app, nil)
	short := f.signedInWithPassword("alex", e.secret+"alex")
	for range 3 {
		if p = short.connections("GET", "connections", ""); !p.Connections[0].Allowed {
			t.Fatal(p)
		}
		short.allowed(metrics)
	}
	if p = short.connections("POST", "connections/withdraw-all", `{}`); p.Connections[0].Allowed || r.consent() != "f" {
		t.Fatal(p)
	}
	short.api(200, "POST", "sign-out", `{}`)
	short.api(401, "GET", "connections", "")

	// A disabled account is out at once, for connections as for choices.
	account["enabled"] = false
	e.admin("PUT", "/family/users/"+alexID, 204, account, nil)
	alex.api(401, "GET", "connections", "")
	for _, private := range []string{"eyJ", alexID, "client_assertion", "home.example:"} {
		if strings.Contains(alex.seen.String()+short.seen.String(), private) {
			t.Fatalf("the page received %q", private)
		}
	}
}
