// Package issuertest is a disposable HTTPS stand-in for one Identity server,
// for tests and the local demo only. Keys, people and tokens are synthetic and
// die with the process. It has no passwords: anyone can pick any person.
package issuertest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	Secret    = "synthetic/synthetic+synthetic=synthetic" // must be form-encoded when sent
	App       = "shield-app"
	Program   = "shield-worker"
	WebApp    = "shield-web"
	WebSecret = "synthetic-web-secret-0123456789abcdef"
)

// People can sign in. A name appears only in the ID token, never in an access token.
var People = map[string]string{
	"alex":  "11111111-aaaa-4aaa-8aaa-111111111111",
	"blair": "22222222-bbbb-4bbb-8bbb-222222222222",
}

type Claims map[string]any

// TB is the part of testing.TB used here, so the demo does not link testing.
type TB interface {
	Helper()
	Fatal(...any)
	Cleanup(func())
}

type grant struct {
	query    url.Values
	person   string
	authTime int64
}

// Issuer serves any Space name under one origin with one shared key, so tests
// can show that the issuer itself, not only the key, separates Spaces.
type Issuer struct {
	*httptest.Server
	key      *rsa.PrivateKey
	mu       sync.Mutex
	revoked  map[string]bool
	codes    map[string]grant
	refresh  map[string]grant
	down     bool
	next     int
	checks   int // introspection requests received
	lifetime int64
	tamper   func(kind string, claims Claims)
}

func New(t TB) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &Issuer{key: key, revoked: map[string]bool{}, codes: map[string]grant{}, refresh: map[string]grant{}, lifetime: 300}
	i.Server = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	t.Cleanup(i.Close)
	return i
}

func (i *Issuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	at := strings.LastIndex(r.URL.Path, "/")
	space, name := i.URL+r.URL.Path[:at], r.URL.Path[at+1:]
	w.Header().Set("Content-Type", "application/json")
	var out any
	switch name {
	case "openid-configuration":
		space = strings.TrimSuffix(space, "/.well-known")
		out = Claims{"issuer": space, "jwks_uri": space + "/certs", "introspection_endpoint": space + "/introspect",
			"authorization_endpoint": space + "/auth", "token_endpoint": space + "/token", "revocation_endpoint": space + "/revoke",
			"end_session_endpoint": space + "/logout", "id_token_signing_alg_values_supported": []string{"RS256"}}
	case "certs":
		out = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "current", Algorithm: "RS256", Use: "sig"}}}
	case "introspect":
		i.checks++
		if _, password, _ := r.BasicAuth(); i.down || password != url.QueryEscape(Secret) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var claims Claims
		parsed, err := jwt.ParseSigned(r.PostFormValue("token"), []jose.SignatureAlgorithm{jose.RS256})
		if err != nil || parsed.Claims(&i.key.PublicKey, &claims) != nil || i.revoked[fmt.Sprint(claims["jti"])] || i.revoked[fmt.Sprint(claims["sub"])] {
			out = Claims{"active": false}
			break
		}
		claims["active"] = true
		out = claims
	case "auth":
		i.authorize(w, r)
		return
	case "logout":
		http.SetCookie(w, &http.Cookie{Name: "issuer-sso", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><title>Signed out</title><p>Signed out of the test Identity."))
		return
	case "token", "revoke":
		if id, password, _ := r.BasicAuth(); i.down || id != WebApp || password != WebSecret {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if name == "revoke" {
			delete(i.refresh, r.PostFormValue("token"))
			return
		}
		tokens, ok := i.issue(space, r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			tokens = Claims{"error": "invalid_grant"}
		}
		out = tokens
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (i *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	person := q.Get("person")
	if c, err := r.Cookie("issuer-sso"); err == nil && person == "" && q.Get("prompt") != "login" {
		person = c.Value
	}
	if q.Get("client_id") != WebApp || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if People[person] == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><title>Test Identity</title><h1>Test Identity</h1><p>Pick a made-up person.")
		for _, name := range []string{"alex", "blair"} {
			q.Set("person", name)
			_, _ = fmt.Fprintf(w, `<p><a href="?%s">Continue as %s</a>`, html.EscapeString(q.Encode()), name)
		}
		return
	}
	i.next++
	code := fmt.Sprintf("code-%d", i.next)
	i.codes[code] = grant{q, person, time.Now().Unix()}
	http.SetCookie(w, &http.Cookie{Name: "issuer-sso", Value: person, Path: "/", Secure: true, HttpOnly: true})
	back := url.Values{"state": {q.Get("state")}, "code": {code}, "iss": {strings.TrimSuffix(i.URL+r.URL.Path, "/auth")}}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
}

func hash(value string, size int) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:size])
}

// issue requires i.mu.
func (i *Issuer) issue(space string, r *http.Request) (Claims, bool) {
	var g grant
	var ok bool
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		code := r.PostFormValue("code")
		g, ok = i.codes[code]
		delete(i.codes, code)
		ok = ok && hash(r.PostFormValue("code_verifier"), 32) == g.query.Get("code_challenge") && r.PostFormValue("redirect_uri") == g.query.Get("redirect_uri")
	case "refresh_token":
		old := r.PostFormValue("refresh_token")
		g, ok = i.refresh[old]
		delete(i.refresh, old) // each refresh token works once
	}
	subject := People[g.person]
	if !ok || i.revoked[subject] {
		return nil, false
	}
	i.next++
	now := time.Now().Unix()
	access := Claims{"iss": space, "aud": "shield-api", "sub": subject, "client_id": WebApp, "azp": WebApp, "scope": g.query.Get("scope"),
		"jti": fmt.Sprintf("token-%d", i.next), "iat": now, "exp": now + i.lifetime, "auth_time": g.authTime}
	id := Claims{"iss": space, "aud": WebApp, "azp": WebApp, "sub": subject, "nonce": g.query.Get("nonce"), "iat": now, "exp": now + 300, "auth_time": g.authTime, "preferred_username": g.person}
	if i.tamper != nil {
		i.tamper("access", access)
	}
	bearer, err := i.sign("at+jwt", access)
	id["at_hash"] = hash(bearer, 16)
	if i.tamper != nil {
		i.tamper("id", id)
	}
	idToken, err2 := i.sign("JWT", id)
	if err != nil || err2 != nil {
		return nil, false
	}
	renew := fmt.Sprintf("refresh-%d", i.next)
	i.refresh[renew] = g
	return Claims{"access_token": bearer, "token_type": "Bearer", "expires_in": i.lifetime, "refresh_token": renew, "id_token": idToken}, true
}

func (i *Issuer) sign(kind string, claims Claims) (string, error) {
	claims = maps.Clone(claims)
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: i.key, KeyID: "current"}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(kind)))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(map[string]any(claims)).Serialize()
}

func (i *Issuer) Space(name string) string { return i.URL + "/realms/" + name }

func (i *Issuer) Roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(i.Certificate())
	return roots
}

// Token signs a person's token. A nil change removes that claim.
func (i *Issuer) Token(t TB, space, subject, scope string, changes Claims) string {
	t.Helper()
	i.mu.Lock()
	i.next++
	id := fmt.Sprintf("token-%d", i.next)
	i.mu.Unlock()
	now := time.Now().Unix()
	claims := Claims{"iss": i.Space(space), "aud": "shield-api", "sub": subject, "client_id": App, "azp": App,
		"scope": "openid " + scope, "jti": id, "iat": now, "exp": now + 300, "auth_time": now - 60}
	maps.Copy(claims, changes)
	kind := "at+jwt"
	if v, ok := claims["typ"].(string); ok {
		kind = v
		delete(claims, "typ")
	}
	token, err := i.sign(kind, claims)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Revoke ends one token without affecting any other.
func (i *Issuer) Revoke(t TB, token string) {
	t.Helper()
	var claims Claims
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || parsed.Claims(&i.key.PublicKey, &claims) != nil {
		t.Fatal("cannot revoke an invalid token")
	}
	i.set(func() { i.revoked[fmt.Sprint(claims["jti"])] = true })
}

func (i *Issuer) set(change func()) {
	i.mu.Lock()
	defer i.mu.Unlock()
	change()
}

// Disable ends every token and refresh of one person.
func (i *Issuer) Disable(person string) { i.set(func() { i.revoked[People[person]] = true }) }

// SetDown makes introspection and token requests fail while keys stay available.
func (i *Issuer) SetDown(down bool) { i.set(func() { i.down = down }) }

// SetLifetime changes how long new access tokens last, in seconds.
func (i *Issuer) SetLifetime(seconds int64) { i.set(func() { i.lifetime = seconds }) }

// Tamper edits claims of kind "access" or "id" before signing.
func (i *Issuer) Tamper(edit func(kind string, claims Claims)) { i.set(func() { i.tamper = edit }) }

func (i *Issuer) CheckCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.checks
}

// RefreshCount is the number of usable refresh tokens.
func (i *Issuer) RefreshCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.refresh)
}
