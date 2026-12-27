//go:build linux

package web

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/webui"
)

const (
	metrics = "demo-local-metrics"
	remote  = "demo-remote-assistance"
)

type fixture struct {
	t      *testing.T
	issuer *issuertest.Issuer
	site   *httptest.Server
	server *Server
	root   string
	clock  time.Duration
	engine *x509.Certificate // of a real Identity engine, if one is used
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, issuer: issuertest.New(t), root: filepath.Join(t.TempDir(), "choices")}
	f.site = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.server.ServeHTTP(w, r) }))
	t.Cleanup(f.site.Close)
	f.restart()
	return f
}

func (f *fixture) config() Config {
	return Config{PublicURL: f.site.URL, Issuer: f.issuer.Space("personal"), ClientID: issuertest.WebApp, ClientKey: f.issuer.WebKey,
		APIKey: f.issuer.APIKey, Instance: "home", Directory: f.root, RootCAs: f.issuer.Roots(),
		Files: map[string][]byte{"/": []byte("<html>page</html>"), "/assets/app.js": []byte("// page")}}
}

func (f *fixture) restart() {
	f.t.Helper()
	s, err := New(f.t.Context(), f.config())
	if err != nil {
		f.t.Fatal(err)
	}
	s.store.now = func() time.Time { return time.Now().Add(f.clock) }
	f.server = s
}

// browser keeps cookies like one browser profile. It never follows redirects.
type browser struct {
	f     *fixture
	jar   *cookiejar.Jar
	token string
	seen  strings.Builder // everything the page could read
}

func (f *fixture) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{f: f, jar: jar}
}

func (b *browser) send(method, address, body string, headers map[string]string) (*http.Response, string) {
	b.f.t.Helper()
	r, err := http.NewRequest(method, address, strings.NewReader(body))
	if err != nil {
		b.f.t.Fatal(err)
	}
	if strings.HasPrefix(address, b.f.site.URL) && method == "POST" {
		r.Header.Set("Origin", b.f.site.URL)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(webui.TokenHeader, b.token)
	}
	for k, v := range headers {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	roots := b.f.issuer.Roots()
	roots.AddCert(b.f.site.Certificate())
	if b.f.engine != nil {
		roots.AddCert(b.f.engine)
	}
	transport := b.f.site.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.RootCAs = roots
	defer transport.CloseIdleConnections()
	client := &http.Client{Jar: b.jar, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(r)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	if strings.HasPrefix(address, b.f.site.URL) {
		b.seen.Write(raw)
		b.seen.WriteString(response.Header.Get("Location"))
	}
	return response, string(raw)
}

func (b *browser) api(want int, method, path, body string) string {
	b.f.t.Helper()
	response, text := b.send(method, b.f.site.URL+"/api/v1/"+path, body, nil)
	if response.StatusCode != want {
		b.f.t.Fatalf("%s %s: status %d, want %d: %s", method, path, response.StatusCode, want, text)
	}
	return text
}

func (b *browser) session() page {
	b.f.t.Helper()
	var p page
	if err := json.Unmarshal([]byte(b.api(200, "GET", "session", "")), &p); err != nil {
		b.f.t.Fatal(err)
	}
	b.token = p.Token
	return p
}

// start asks to sign in and returns Identity's address.
func (b *browser) start(another bool) string {
	b.f.t.Helper()
	if p := b.session(); p.Mode != "signed-out" {
		b.f.t.Fatal("already signed in")
	}
	body := `{"another_account":false}`
	if another {
		body = `{"another_account":true}`
	}
	var next struct{ Next string }
	if err := json.Unmarshal([]byte(b.api(200, "POST", "sign-in", body)), &next); err != nil {
		b.f.t.Fatal(err)
	}
	return next.Next
}

// approve lets the named person continue at Identity and returns the callback.
func (b *browser) approve(address, person string) string {
	b.f.t.Helper()
	if person != "" {
		address += "&person=" + person
	}
	response, body := b.send("GET", address, "", nil)
	if response.StatusCode != http.StatusFound {
		b.f.t.Fatal("Identity did not continue", response.StatusCode, body)
	}
	return response.Header.Get("Location")
}

func (b *browser) follow(callback, want string) {
	b.f.t.Helper()
	response, _ := b.send("GET", callback, "", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != want {
		b.f.t.Fatalf("callback went to %q (%d), want %q", response.Header.Get("Location"), response.StatusCode, want)
	}
}

func (f *fixture) signedIn(person string) *browser {
	f.t.Helper()
	b := f.browser()
	b.follow(b.approve(b.start(false), person), "/")
	if b.session().Mode != "signed-in" {
		f.t.Fatal("not signed in")
	}
	return b
}

func (b *browser) allowed(want ...string) webui.Snapshot {
	b.f.t.Helper()
	var s webui.Snapshot
	if err := json.Unmarshal([]byte(b.api(200, "GET", "choices", "")), &s); err != nil {
		b.f.t.Fatal(err)
	}
	var got []string
	for _, p := range s.Purposes {
		if p.Allowed {
			got = append(got, p.ID)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		b.f.t.Fatalf("allowed %v, want %v", got, want)
	}
	return s
}

func (b *browser) explain(purpose string) string {
	b.f.t.Helper()
	var e webui.Explanation
	if err := json.Unmarshal([]byte(b.api(200, "POST", "impact", `{"purpose":"`+purpose+`","grant":true}`)), &e); err != nil {
		b.f.t.Fatal(err)
	}
	return e.Digest
}

func grant(purpose, digest string) string {
	return `{"purpose":"` + purpose + `","notice_version":"1","grant":true,"acknowledged":true,"revision":"0","impact":"` + digest + `"}`
}

func withdraw(purpose string) string {
	return `{"purpose":"` + purpose + `","notice_version":"1","grant":false,"acknowledged":false,"revision":"0"}`
}

func (b *browser) allow(purpose string) {
	b.f.t.Helper()
	b.api(200, "POST", "choices", grant(purpose, b.explain(purpose)))
}

func TestTwoPeopleManageTheirOwnChoices(t *testing.T) {
	f := setup(t)
	alex, blair := f.signedIn("alex"), f.signedIn("blair")
	alex.allowed()
	alex.allow(metrics)
	alex.allow(remote)
	alex.allowed(metrics, remote)
	blair.allowed()
	blair.allow(metrics)
	alex.api(200, "POST", "choices", withdraw(metrics))
	s := alex.allowed(remote)
	if len(s.Activity) != 2 || s.Activity[0].Granted || s.Activity[0].Purpose != metrics || s.ActivityRecorded != "3" || s.Activity[0].SourceEffect != webui.EffectNotObserved {
		t.Fatal("latest decision per purpose, newest first", s.Activity)
	}
	alex.api(200, "POST", "withdraw-all", `{}`)
	alex.allowed()
	blair.allowed(metrics)

	// Choices outlive the service; sessions do not.
	f.restart()
	blair.api(401, "GET", "choices", "")
	f.signedIn("blair").allowed(metrics)
	f.signedIn("alex").allowed()
}

func TestTokensAndNamesStayOnTheServer(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	b.allow(metrics)
	b.allowed(metrics)
	b.api(200, "POST", "sign-out", `{}`)
	// The session check names the person to themselves. Nothing else may.
	seen, named := b.seen.String(), `"mode":"signed-in","token":"`+b.token+`","account":"alex"}`
	if strings.Count(seen, "alex") != 1 || strings.Count(seen, named) != 1 {
		t.Fatal("the account name left the session check")
	}
	seen = strings.Replace(seen, named, "", 1)
	for _, private := range []string{"eyJ", "refresh-", issuertest.People["alex"], "client_assertion", f.root, "instance-"} {
		if strings.Contains(seen, private) {
			t.Fatalf("the page received %q", private)
		}
	}
	address, _ := url.Parse(f.site.URL)
	for _, c := range b.jar.Cookies(address) {
		if strings.HasPrefix(c.Name, "__Host-") {
			t.Fatal("cookie left after sign-out", c.Name)
		}
	}
}

func TestCookiesAndHeaders(t *testing.T) {
	f := setup(t)
	b := f.browser()
	callback := b.approve(b.start(false), "alex")
	response, _ := b.send("GET", callback, "", nil)
	names := map[string]bool{}
	for _, c := range response.Cookies() {
		names[c.Name] = true
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			t.Fatal("weak cookie", c)
		}
	}
	if !names[sessionCookie] || !names[signInCookie] {
		t.Fatal("expected a new session and a cleared sign-in", names)
	}
	for _, path := range []string{"/", "/assets/app.js", "/missing", "/api/v1/choices", "/api/v1/missing", "/callback"} {
		response, _ := b.send("GET", f.site.URL+path, "", nil)
		h := response.Header
		if h.Get("Cache-Control") != "no-store" || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("Strict-Transport-Security") == "" || h.Get("X-Frame-Options") != "DENY" {
			t.Fatal("missing protection on", path)
		}
	}
}

func TestSignInIsBoundToOneBrowserAndUsedOnce(t *testing.T) {
	f := setup(t)
	victim, attacker := f.browser(), f.browser()
	callback := victim.approve(victim.start(false), "alex")
	theirs := attacker.approve(attacker.start(false), "blair")

	const failed = "/#sign-in-failed"
	attacker.follow(callback, failed) // stolen callback
	victim.follow(theirs, failed)     // planted callback: nobody is signed in as somebody else
	victim.follow(f.site.URL+"/callback", failed)
	victim.follow(callback+"&state=x", failed)
	victim.follow(strings.Replace(callback, "state=", "state=x", 1), failed)
	victim.follow(callback, "/")
	if victim.session().Mode != "signed-in" {
		t.Fatal("the real sign-in was lost")
	}
	victim.follow(callback, failed)
	victim.allowed()

	again := f.browser()
	bad := again.approve(again.start(false), "alex")
	again.follow(strings.Replace(bad, "code=code-", "code=other-", 1), failed)
	again.follow(bad, failed) // consumed by the failed attempt
	again.api(401, "GET", "choices", "")

	canceled := f.browser()
	address, _ := url.Parse(canceled.start(false))
	canceled.follow(f.site.URL+"/callback?error=access_denied&state="+address.Query().Get("state"), failed)

	late := f.browser()
	callback = late.approve(late.start(false), "alex")
	f.clock += signInLifetime
	late.follow(callback, failed)
}

func TestSignInRequestFollowsTheContract(t *testing.T) {
	f := setup(t)
	b := f.browser()
	address, err := url.Parse(b.start(false))
	if err != nil {
		t.Fatal(err)
	}
	q := address.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) < 40 || len(q.Get("nonce")) < 40 ||
		q.Get("redirect_uri") != f.site.URL+CallbackPath || q.Get("scope") != "openid shield.choices.read shield.choices.write" || q.Has("prompt") || q.Has("client_secret") {
		t.Fatal(q)
	}
	b.api(403, "POST", "sign-in", `{"another_account":false}`) // one start per offer
	fresh, _ := url.Parse(b.start(true))
	if fresh.Query().Get("prompt") != "login" || fresh.Query().Get("max_age") != "0" || fresh.Query().Get("state") == q.Get("state") {
		t.Fatal(fresh.Query())
	}
}

func TestAnotherAccountNeedsFreshSignIn(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	b.api(200, "POST", "sign-out", `{}`)
	// Identity still remembers Alex, so an ordinary sign-in returns as Alex.
	b.follow(b.approve(b.start(false), ""), "/")
	b.session()
	b.api(200, "POST", "sign-out", `{}`)
	address := b.start(true)
	if response, _ := b.send("GET", address, "", nil); response.StatusCode != 200 {
		t.Fatal("Identity did not ask who is signing in")
	}
	b.follow(b.approve(address, "blair"), "/")

	// Identity ignoring the request must not pass as a fresh sign-in.
	f.issuer.Tamper(func(kind string, c issuertest.Claims) { c["auth_time"] = time.Now().Unix() - 60 })
	other := f.browser()
	other.follow(other.approve(other.start(true), "blair"), "/#sign-in-failed")
	other.follow(other.approve(other.start(false), "blair"), "/")
}

func TestUntrustworthyIdentityRepliesAreRefused(t *testing.T) {
	f := setup(t)
	for name, edit := range map[string]func(kind string, c issuertest.Claims){
		"wrong nonce":            func(k string, c issuertest.Claims) { set(k, "id", c, "nonce", "other") },
		"no nonce":               func(k string, c issuertest.Claims) { set(k, "id", c, "nonce", nil) },
		"other app":              func(k string, c issuertest.Claims) { set(k, "id", c, "aud", "other-web") },
		"several apps":           func(k string, c issuertest.Claims) { set(k, "id", c, "aud", []string{issuertest.WebApp, "other"}) },
		"other issuer":           func(k string, c issuertest.Claims) { set(k, "id", c, "iss", f.issuer.Space("family")) },
		"expired":                func(k string, c issuertest.Claims) { set(k, "id", c, "exp", time.Now().Unix()-10) },
		"no sign-in time":        func(k string, c issuertest.Claims) { set(k, "id", c, "auth_time", nil) },
		"another access token":   func(k string, c issuertest.Claims) { set(k, "id", c, "at_hash", "AAAAAAAAAAAAAAAAAAAAAA") },
		"unbound access token":   func(k string, c issuertest.Claims) { set(k, "id", c, "at_hash", nil) },
		"access without scope":   func(k string, c issuertest.Claims) { set(k, "access", c, "scope", "openid") },
		"access for another API": func(k string, c issuertest.Claims) { set(k, "access", c, "aud", "mesh-api") },
	} {
		t.Run(name, func(t *testing.T) {
			f.issuer.Tamper(edit)
			b := f.browser()
			b.follow(b.approve(b.start(false), "alex"), "/#sign-in-failed")
			b.api(401, "GET", "choices", "")
		})
	}
}

func set(kind, want string, c issuertest.Claims, name string, value any) {
	if kind == want {
		c[name] = value
	}
}

func TestPageOfOnePersonCannotActForTheNext(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	digest, stale := b.explain(metrics), b.token
	b.api(200, "POST", "sign-out", `{}`)
	b.follow(b.approve(b.start(true), "blair"), "/")
	// Alex's page is still open in another tab. The browser now sends Blair's
	// cookie, and Alex's review would be just as valid for Blair.
	b.token = stale
	b.api(403, "POST", "choices", grant(metrics, digest))
	b.api(403, "POST", "withdraw-all", `{}`)
	b.session()
	b.allowed()
}

func TestAccountNameIsOnlyForReading(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	if got := b.session().Account; got != "alex" {
		t.Fatal("wrong account name", got)
	}
	b.allow(metrics)
	b.api(200, "POST", "sign-out", `{}`)
	if b.session().Account != "" {
		t.Fatal("a signed-out page still names somebody")
	}
	for name, claim := range map[string]any{
		"missing":      nil,
		"not text":     7,
		"line break":   "alex\nblair",
		"direction":    "alex\u202eriahlb",
		"far too long": strings.Repeat("a", 256),
	} {
		f.issuer.Tamper(func(kind string, c issuertest.Claims) {
			if kind != "id" {
				return
			}
			c["preferred_username"] = claim
			if claim == nil {
				delete(c, "preferred_username")
			}
		})
		visitor := f.browser()
		callback := visitor.approve(visitor.start(false), "alex")
		if name == "not text" {
			visitor.follow(callback, "/#sign-in-failed")
			continue
		}
		visitor.follow(callback, "/")
		if got := visitor.session().Account; got != "" {
			t.Errorf("%s: showed %q", name, got)
		}
	}
	// Somebody else's name does not open somebody else's choices.
	f.issuer.Tamper(func(kind string, c issuertest.Claims) {
		if kind == "id" {
			c["preferred_username"] = "alex"
		}
	})
	blair := f.signedIn("blair")
	if blair.session().Account != "alex" {
		t.Fatal("the test did not change the name")
	}
	blair.allowed()
}

func TestOnlyThisSiteCanAct(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	for name, headers := range map[string]map[string]string{
		"no origin":       {"Origin": ""},
		"foreign origin":  {"Origin": "https://evil.invalid"},
		"null origin":     {"Origin": "null"},
		"cross-site":      {"Sec-Fetch-Site": "cross-site"},
		"sibling site":    {"Sec-Fetch-Site": "same-site"},
		"typed address":   {"Sec-Fetch-Site": "none"},
		"no page token":   {webui.TokenHeader: ""},
		"wrong token":     {webui.TokenHeader: "x"},
		"HTTP downgraded": {"Origin": strings.Replace(f.site.URL, "https", "http", 1)},
	} {
		if response, _ := b.send("POST", f.site.URL+"/api/v1/withdraw-all", `{}`, headers); response.StatusCode != 403 {
			t.Error(name, response.StatusCode)
		}
	}
	if response, _ := b.send("GET", f.site.URL+"/api/v1/choices", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); response.StatusCode != 403 {
		t.Error("cross-site read", response.StatusCode)
	}
	for _, path := range []string{"/?x=1", "/api/v1/choices?x=1"} {
		if response, _ := b.send("GET", f.site.URL+path, "", nil); response.StatusCode != 403 {
			t.Error(path, response.StatusCode)
		}
	}
	r := httptest.NewRequest("GET", f.site.URL+"/", nil)
	r.URL.Scheme, r.URL.Host, r.Host = "", "", "evil.invalid"
	w := httptest.NewRecorder()
	f.server.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Error("foreign host", w.Code)
	}
	if response, _ := b.send("DELETE", f.site.URL+"/api/v1/choices", "", map[string]string{"Origin": f.site.URL}); response.StatusCode != 405 {
		t.Error("DELETE", response.StatusCode)
	}
	b.api(405, "GET", "sign-out", "")
	b.api(404, "GET", "admin", "")
	b.api(409, "POST", "sign-in", `{"another_account":false}`)
}

func TestInvalidDecisions(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	digest := b.explain(metrics)
	for name, body := range map[string]string{
		"empty": "", "no purpose": `{"grant":false}`, "no direction": `{"purpose":"demo-local-metrics"}`, "unknown purpose": withdraw("private-name"),
		"not acknowledged": strings.Replace(grant(metrics, digest), `"acknowledged":true`, `"acknowledged":false`, 1),
		"no review":        `{"purpose":"demo-local-metrics","grant":true,"acknowledged":true}`,
		"names a person":   strings.Replace(grant(metrics, digest), `{`, `{"subject":"someone",`, 1),
		"two objects":      grant(metrics, digest) + `{}`,
	} {
		if text := b.api(400, "POST", "choices", body); strings.Contains(text, "private-name") {
			t.Fatal(name, "echoed")
		}
	}
	b.api(409, "POST", "choices", grant(remote, digest))
	b.api(200, "POST", "choices", grant(metrics, digest))
	b.api(409, "POST", "choices", grant(metrics, digest))
	b.allowed(metrics)
}

func TestSessionsEnd(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	f.clock += idleLimit - time.Minute
	b.allowed()
	f.clock += idleLimit - time.Minute
	b.allowed() // activity extends the session
	f.clock += idleLimit
	b.api(401, "GET", "choices", "")

	b = f.signedIn("alex")
	for _, s := range f.server.store.sessions {
		s.limit.SetLimit(rate.Inf)
	}
	for used := time.Duration(0); used < sessionLimit-10*time.Minute; used += 10 * time.Minute {
		b.session()
		f.clock += 10 * time.Minute
	}
	f.clock += 10 * time.Minute
	b.api(401, "GET", "choices", "") // the total limit applies even when active
}

func TestSignOutEndsAccessEverywhereItWasHeld(t *testing.T) {
	f := setup(t)
	b, other := f.signedIn("alex"), f.signedIn("alex")
	address, _ := url.Parse(f.site.URL)
	stolen := b.jar.Cookies(address)
	before := f.issuer.RefreshCount()
	b.api(200, "POST", "sign-out", `{}`)
	if f.issuer.RefreshCount() != before-1 {
		t.Fatal("Identity still accepts the refresh token")
	}
	copied := f.browser()
	copied.jar.SetCookies(address, stolen)
	if copied.session().Mode != "signed-out" {
		t.Fatal("the session outlived sign-out")
	}
	copied.api(401, "GET", "choices", "")
	other.allowed()

	// Signing out must work even when Identity does not.
	f.issuer.SetDown(true)
	other.session()
	other.api(200, "POST", "sign-out", `{}`)
	other.api(401, "GET", "choices", "")
}

func TestCallbackNamesTheIssuerAndKeepsAnOpenSession(t *testing.T) {
	f := setup(t)
	b := f.browser()
	callback, _ := url.Parse(b.approve(b.start(false), "alex"))
	query := callback.Query()
	query.Set("iss", f.issuer.Space("family"))
	callback.RawQuery = query.Encode()
	b.follow(callback.String(), "/#sign-in-failed")

	// A second tab can finish signing in while the first one's attempt is open.
	address, _ := url.Parse(f.site.URL)
	waiting := b.approve(b.start(false), "blair")
	b.jar.SetCookies(address, f.signedIn("alex").jar.Cookies(address))
	before := b.jar.Cookies(address)
	b.follow(waiting, "/")
	after := b.jar.Cookies(address)
	if value(before) == "" || value(before) != value(after) {
		t.Fatal("an open session was replaced")
	}
}

func value(cookies []*http.Cookie) string {
	for _, c := range cookies {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	return ""
}

func TestRenewalAndOutage(t *testing.T) {
	f := setup(t)
	f.issuer.SetLifetime(10) // always close to expiry, so every call renews
	b := f.signedIn("alex")
	b.allow(metrics)
	b.allowed(metrics)

	f.issuer.SetDown(true)
	b.api(503, "GET", "choices", "")
	b.api(503, "POST", "withdraw-all", `{}`)
	f.issuer.SetDown(false)
	b.allowed(metrics) // the outage did not sign anybody out

	f.issuer.Disable("alex")
	b.api(401, "GET", "choices", "")
	if b.session().Mode != "signed-out" {
		t.Fatal("a disabled account kept its session")
	}
}

func TestKeysAreReplacedWithoutAnInterruption(t *testing.T) {
	f := setup(t)
	f.issuer.SetLifetime(10) // always close to expiry, so every call renews
	old := f.signedIn("alex")
	old.allow(metrics)

	// Both keys are registered while the service moves over.
	app, api := issuertest.NewKey(t), issuertest.NewKey(t)
	f.issuer.Register(t, issuertest.WebApp, f.issuer.WebKey, app)
	f.issuer.Register(t, "shield-api", f.issuer.APIKey, api)
	old.allowed(metrics)

	// Then only the new ones. A service still on the old key cannot tell who is
	// signed in, so it shows nothing, but it signs nobody out by mistake.
	f.issuer.Register(t, issuertest.WebApp, app)
	old.api(503, "GET", "choices", "")
	f.issuer.Register(t, issuertest.WebApp, f.issuer.WebKey, app)
	old.allowed(metrics)
	f.issuer.Register(t, "shield-api", api)
	old.api(503, "GET", "choices", "")

	f.issuer.Register(t, issuertest.WebApp, app)
	f.issuer.WebKey, f.issuer.APIKey = app, api
	f.restart()
	b := f.signedIn("alex")
	b.allowed(metrics)
	before := f.issuer.RefreshCount()
	b.api(200, "POST", "sign-out", `{}`)
	if f.issuer.RefreshCount() != before-1 {
		t.Fatal("sign-out did not reach Identity with the new key")
	}
}

func TestEveryRequestToIdentityCarriesItsOwnProof(t *testing.T) {
	var forms []url.Values
	read := -1 // size of the body sent with the last GET
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			body, _ := io.ReadAll(r.Body)
			read = len(body)
		}
		_ = r.ParseForm()
		if r.Header.Get("Authorization") != "" {
			t.Error("a password was sent")
		}
		forms = append(forms, r.PostForm)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := identityClient(Config{RootCAs: roots, ClientKey: issuertest.NewKey(t), ClientID: "shield-web", Issuer: server.URL})
	send := func(method, body string) error {
		r, _ := http.NewRequest(method, server.URL+"/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("shield-web", "left over")
		if method == "GET" {
			r.Header.Del("Authorization")
		}
		response, err := client.Do(r)
		if err == nil {
			_ = response.Body.Close()
		}
		return err
	}
	for _, body := range []string{"grant_type=refresh_token&refresh_token=a%2Bb&client_secret=x", "token=c", ""} {
		if err := send("POST", body); err != nil {
			t.Fatal(err)
		}
	}
	proofs := map[string]bool{}
	for _, form := range forms {
		proofs[form.Get("client_assertion")] = true
		if form.Get("client_id") != "shield-web" || form.Has("client_secret") || len(form["client_assertion"]) != 1 {
			t.Fatal("wrong form", form)
		}
	}
	if len(forms) != 3 || len(proofs) != 3 || proofs[""] || forms[0].Get("refresh_token") != "a+b" || forms[1].Get("token") != "c" {
		t.Fatal("each request needs its own proof", len(forms), len(proofs))
	}
	if err := send("GET", ""); err != nil || read != 0 {
		t.Fatal("a proof was sent where none is needed", err)
	}
	if send("POST", "a=%zz") == nil || send("POST", "a="+strings.Repeat("b", maxForm)) == nil || len(forms) != 4 {
		t.Fatal("an unusable form was sent")
	}
}

func TestDisabledAccountStopsAtTheNextCall(t *testing.T) {
	f := setup(t)
	alex, blair := f.signedIn("alex"), f.signedIn("blair")
	f.issuer.Disable("alex")
	alex.api(401, "POST", "withdraw-all", `{}`)
	blair.allowed()
}

func TestRenewedTokenMustBelongToTheSamePerson(t *testing.T) {
	f := setup(t)
	f.issuer.SetLifetime(10)
	b := f.signedIn("alex")
	f.issuer.Tamper(func(_ string, c issuertest.Claims) { c["sub"] = issuertest.People["blair"] })
	b.api(401, "GET", "choices", "")
	f.issuer.Tamper(nil)
	f.signedIn("blair").allowed()
}

func TestRequestLimits(t *testing.T) {
	f := setup(t)
	noisy, quiet := f.signedIn("alex"), f.signedIn("blair")
	limited := false
	for range 40 {
		response, _ := noisy.send("GET", f.site.URL+"/api/v1/session", "", nil)
		limited = limited || response.StatusCode == 429 && response.Header.Get("Retry-After") != ""
	}
	if !limited {
		t.Fatal("one session was never limited")
	}
	quiet.allowed()

	full := newStore(time.Now)
	for range maxEntries {
		if _, _, ok := full.offer(""); !ok {
			t.Fatal("refused too early")
		}
	}
	if _, _, ok := full.offer(""); ok {
		t.Fatal("sign-in attempts are not bounded")
	}
	full.now = func() time.Time { return time.Now().Add(signInLifetime) }
	if _, _, ok := full.offer(""); !ok {
		t.Fatal("expired attempts were not removed")
	}
}

func TestConfigurationIsCompleteOrRefused(t *testing.T) {
	f := setup(t)
	for name, change := range map[string]func(*Config){
		"plain HTTP":           func(c *Config) { c.PublicURL = strings.Replace(c.PublicURL, "https", "http", 1) },
		"trailing slash":       func(c *Config) { c.PublicURL += "/" },
		"path":                 func(c *Config) { c.PublicURL += "/shield" },
		"upper case":           func(c *Config) { c.PublicURL = "https://Shield.example.invalid" },
		"credentials":          func(c *Config) { c.PublicURL = "https://a@shield.example.invalid" },
		"no address":           func(c *Config) { c.PublicURL = "" },
		"no issuer":            func(c *Config) { c.Issuer = "" },
		"untrusted issuer":     func(c *Config) { c.RootCAs = nil },
		"no client":            func(c *Config) { c.ClientID = "" },
		"client is the API":    func(c *Config) { c.ClientID = "shield-api" },
		"no app key":           func(c *Config) { c.ClientKey = nil },
		"no API key":           func(c *Config) { c.APIKey = nil },
		"one key for both":     func(c *Config) { c.APIKey = c.ClientKey },
		"no instance":          func(c *Config) { c.Instance = "" },
		"no page":              func(c *Config) { c.Files = nil },
		"relative data folder": func(c *Config) { c.Directory = "choices" },
	} {
		c := f.config()
		change(&c)
		if _, err := New(t.Context(), c); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestCredentialsNeverFollowARedirect(t *testing.T) {
	reached := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			reached = true
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	response, err := identityClient(Config{RootCAs: roots, ClientKey: issuertest.NewKey(t), ClientID: "shield-web", Issuer: server.URL}).
		Post(server.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("code=private"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if reached || response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatal("a request with credentials was redirected")
	}
}
