// Package issuertest is a disposable HTTPS stand-in for one Identity server,
// for tests only. Keys, people and tokens are synthetic and die with the test.
package issuertest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	Secret  = "synthetic secret"
	App     = "shield-app"
	Program = "shield-worker"
)

type Claims map[string]any

// Issuer serves any Space name under one origin with one shared key, so tests
// can show that the issuer itself, not only the key, separates Spaces.
type Issuer struct {
	*httptest.Server
	key     *rsa.PrivateKey
	mu      sync.Mutex
	revoked map[string]bool
	down    bool
	next    int
	checks  int // introspection requests received
}

func New(t *testing.T) *Issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &Issuer{key: key, revoked: map[string]bool{}}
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
		out = Claims{"issuer": space, "jwks_uri": space + "/certs", "introspection_endpoint": space + "/introspect"}
	case "certs":
		out = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "current", Algorithm: "RS256", Use: "sig"}}}
	case "introspect":
		i.checks++
		if _, password, _ := r.BasicAuth(); i.down || password != "synthetic+secret" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var claims Claims
		parsed, err := jwt.ParseSigned(r.PostFormValue("token"), []jose.SignatureAlgorithm{jose.RS256})
		if err != nil || parsed.Claims(&i.key.PublicKey, &claims) != nil || i.revoked[fmt.Sprint(claims["jti"])] {
			out = Claims{"active": false}
			break
		}
		claims["active"] = true
		out = claims
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (i *Issuer) Space(name string) string { return i.URL + "/realms/" + name }

func (i *Issuer) Roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(i.Certificate())
	return roots
}

// Token signs a person's token. A nil change removes that claim.
func (i *Issuer) Token(t *testing.T, space, subject, scope string, changes Claims) string {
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
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: i.key, KeyID: "current"}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(kind)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(map[string]any(claims)).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Revoke ends one token without affecting any other.
func (i *Issuer) Revoke(t *testing.T, token string) {
	t.Helper()
	var claims Claims
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || parsed.Claims(&i.key.PublicKey, &claims) != nil {
		t.Fatal("cannot revoke an invalid token")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.revoked[fmt.Sprint(claims["jti"])] = true
}

// SetDown makes introspection fail while keys stay available.
func (i *Issuer) SetDown(down bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.down = down
}

func (i *Issuer) CheckCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.checks
}
