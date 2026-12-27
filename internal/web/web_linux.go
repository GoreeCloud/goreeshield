//go:build linux

// Package web serves the Privacy Center to people who sign in with GoreeCloud
// Identity. The browser holds one opaque cookie; tokens stay on the server.
// Purposes are still synthetic, and no real issuer or account is configured.
package web

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/time/rate"

	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/personal"
	"github.com/GoreeCloud/goreeshield/internal/relay"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
	"github.com/GoreeCloud/goreeshield/internal/webui"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

const (
	// CallbackPath is the only redirect address to register for this service.
	CallbackPath = "/callback"
	// ConsentPath is for other services, never for a browser.
	ConsentPath = "/service/v1/consent"
	// WithdrawalPath is for programs that delete what they still hold.
	WithdrawalPath = "/service/v1/withdrawal"

	// The __Host- prefix makes browsers insist on HTTPS, this exact host and
	// the whole site, so no other host can set or shadow these cookies.
	sessionCookie = "__Host-goreeshield-session"
	signInCookie  = "__Host-goreeshield-sign-in"

	identityTimeout  = 10 * time.Second
	maxIdentityReply = 1024 * 1024
	maxForm          = 64 * 1024
	refreshEarly     = 15 * time.Second
	clockTolerance   = 5 * time.Second
)

var (
	ErrConfiguration = errors.New("invalid Privacy Center configuration")
	ErrIdentity      = errors.New("GoreeCloud Identity is unavailable")

	errSignedOut = errors.New("signed out")
)

// Config is complete or refused. There are no default addresses.
type Config struct {
	PublicURL string                 // Exact HTTPS origin people open, without a trailing slash.
	Issuer    string                 // Exact issuer of the one Identity Space served.
	ClientID  string                 // This web app's Identity client.
	ClientKey *accesstoken.ClientKey // Proves to Identity that this is that web app.
	APIKey    *accesstoken.ClientKey // Proves that this is shield-api. Never the same key.
	Instance  string
	Directory string         // Private folder for choices.
	RootCAs   *x509.CertPool // Nil uses the system roots.
	Files     map[string][]byte
	Services  map[string][]string // Optional. Services that may ask, and the purposes each may name.
	Deleters  map[string][]string // Optional. Programs that may ask since when a purpose is off, and which purposes.
	RelayURL  string              // Optional. Exact HTTPS origin of GoreeCloud Relay's consent API.
	RelayCAs  *x509.CertPool      // Nil uses the system roots.
}

type Server struct {
	host, origin string
	assets       webui.Assets
	choices      *personal.Service
	store        *store
	visitors     *rate.Limiter // everyone who has not signed in, together
	services     bool
	deleters     bool
	relay        *relay.Client // nil when not configured
	now          func() time.Time

	issuer          string
	client          *http.Client
	oauth           oauth2.Config
	verifier        *oidc.IDTokenVerifier
	revokeURL       string
	identitySignOut string
}

// New contacts Identity once and fails if anything is missing or inconsistent.
func New(ctx context.Context, c Config) (*Server, error) {
	public, err := url.Parse(c.PublicURL)
	if err != nil || public.Host == "" || public.Host != strings.ToLower(public.Host) || c.PublicURL != "https://"+public.Host ||
		c.ClientID == "" || c.ClientID == identity.Audience || c.ClientKey == nil || c.APIKey == nil || c.ClientKey.String() == c.APIKey.String() {
		return nil, ErrConfiguration
	}
	assets, err := webui.NewAssets(c.Files)
	if err != nil {
		return nil, ErrConfiguration
	}
	connection, err := identity.Connect(ctx, identity.Config{Issuer: c.Issuer, Key: c.APIKey, Clients: []string{c.ClientID}, Instance: c.Instance, RootCAs: c.RootCAs, Services: c.Services, Deleters: c.Deleters})
	if errors.Is(err, identity.ErrConfiguration) {
		return nil, ErrConfiguration
	}
	if err != nil {
		return nil, ErrIdentity
	}
	service, err := personal.New(connection, scoped.Directory{Root: c.Directory})
	if errors.Is(err, identity.ErrConfiguration) {
		return nil, ErrConfiguration
	}
	if err != nil {
		return nil, err
	}
	s := &Server{host: public.Host, origin: c.PublicURL, assets: assets, choices: service, store: newStore(time.Now),
		visitors: rate.NewLimiter(20, 100), services: len(c.Services) > 0, deleters: len(c.Deleters) > 0, now: time.Now, issuer: c.Issuer, client: identityClient(c)}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, s.client), c.Issuer)
	if err != nil {
		return nil, ErrIdentity
	}
	var more struct {
		Keys   string `json:"jwks_uri"`
		Revoke string `json:"revocation_endpoint"`
		End    string `json:"end_session_endpoint"`
	}
	if provider.Claims(&more) != nil {
		return nil, ErrIdentity
	}
	endpoint := provider.Endpoint()
	for _, address := range []string{endpoint.AuthURL, endpoint.TokenURL, more.Keys, more.Revoke, more.End} {
		if !strings.HasPrefix(address, c.Issuer+"/") || strings.ContainsAny(address, "?#\\") || strings.Contains(address, "/..") {
			return nil, ErrConfiguration
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInParams // The proof goes in the form.
	s.oauth = oauth2.Config{ClientID: c.ClientID, Endpoint: endpoint, RedirectURL: c.PublicURL + CallbackPath,
		Scopes: []string{oidc.ScopeOpenID, identity.ReadScope, identity.WriteScope}}
	if c.RelayURL != "" {
		if s.relay, err = relay.New(c.RelayURL, c.RelayCAs); err != nil {
			return nil, ErrConfiguration
		}
		s.oauth.Scopes = append(s.oauth.Scopes, relay.ReadScope, relay.WriteScope)
	}
	s.verifier = provider.Verifier(&oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256}, Now: func() time.Time { return s.now() }})
	s.revokeURL = more.Revoke
	// Identity asks the person to confirm. No token is put in the address.
	s.identitySignOut = more.End + "?" + url.Values{"client_id": {c.ClientID}}.Encode()
	return s, nil
}

// identityClient never uses a proxy or follows a redirect, because these
// requests carry credentials, and never reads an unbounded reply.
func identityClient(c Config) *http.Client {
	return &http.Client{Timeout: identityTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: signed{bounded{&http.Transport{TLSClientConfig: &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: identityTimeout, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute}}, c.ClientKey, c.ClientID, c.Issuer}}
}

// signed adds a new proof of this app's key to everything it posts to Identity:
// finishing a sign-in, renewing access and signing out. No request can miss it,
// and no secret is ever sent.
type signed struct {
	http.RoundTripper
	key              *accesstoken.ClientKey
	clientID, issuer string
}

func (s signed) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost {
		return s.RoundTripper.RoundTrip(r)
	}
	if r.Body == nil {
		return nil, ErrIdentity
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxForm+1))
	_ = r.Body.Close()
	if err != nil || len(raw) > maxForm {
		return nil, ErrIdentity
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil || s.key.SignIn(form, s.clientID, s.issuer) != nil {
		return nil, ErrIdentity
	}
	body := form.Encode()
	proven := r.Clone(r.Context())
	proven.Header.Del("Authorization")
	proven.ContentLength = int64(len(body))
	proven.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
	proven.Body, _ = proven.GetBody()
	return s.RoundTripper.RoundTrip(proven)
}

type bounded struct{ http.RoundTripper }

func (b bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := b.RoundTripper.RoundTrip(r)
	if err == nil {
		response.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(response.Body, maxIdentityReply), response.Body}
	}
	return response, err
}

func cookie(name, value string, age time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(age.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

// read returns a cookie only if the browser sent exactly one with that name.
func read(r *http.Request, name string) string {
	if found := r.CookiesNamed(name); len(found) == 1 && len(found[0].Value) <= 64 {
		return found[0].Value
	}
	return ""
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	webui.SetHeaders(w)
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	if r.Host != s.host || r.URL.IsAbs() || r.URL.RawPath != "" {
		http.Error(w, "Request refused", http.StatusForbidden)
		return
	}
	// Identity sends the browser here, so this one address accepts a query and
	// arrives from another site.
	if r.URL.Path == CallbackPath {
		if !s.visitors.Allow() {
			busy(w)
			return
		}
		s.callback(w, r)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "Request refused", http.StatusForbidden)
		return
	}
	if r.URL.Path == ConsentPath && s.services {
		s.consent(w, r)
		return
	}
	if r.URL.Path == WithdrawalPath && s.deleters {
		s.withdrawal(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		s.assets.ServeHTTP(w, r)
		return
	}
	if !s.sameOrigin(r) {
		http.Error(w, "Request refused", http.StatusForbidden)
		return
	}
	s.api(w, r)
}

// consent answers one question from a service about the person it is serving.
// Nothing but an exchanged token identifies either of them.
func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	var ask struct {
		Purpose string `json:"purpose"`
	}
	question(w, r, &ask, func(token string) (any, error) {
		allowed, err := s.choices.Consented(r.Context(), token, ask.Purpose)
		return map[string]bool{"allowed": allowed}, err
	})
}

// withdrawal tells a program since when a person has turned a purpose off, in
// Unix seconds, or null.
func (s *Server) withdrawal(w http.ResponseWriter, r *http.Request) {
	var ask struct {
		Purpose string `json:"purpose"`
		Person  string `json:"person"`
	}
	question(w, r, &ask, func(token string) (any, error) {
		at, known, err := s.choices.WithdrawnSince(r.Context(), token, ask.Purpose, ask.Person)
		var since *int64
		if known {
			seconds := at.Unix()
			since = &seconds
		}
		return map[string]*int64{"withdrawn_at": since}, err
	})
}

// question reads what another program asks. A browser never may.
func question(w http.ResponseWriter, r *http.Request, ask any, answer func(token string) (any, error)) {
	if r.Method != http.MethodPost {
		webui.RefuseMethod(w, "POST")
		return
	}
	for _, name := range []string{"Origin", "Cookie", "Sec-Fetch-Site"} {
		if len(r.Header.Values(name)) != 0 {
			http.Error(w, "Request refused", http.StatusForbidden)
			return
		}
	}
	given := r.Header.Values("Authorization")
	token, bearer := "", false
	if len(given) == 1 {
		token, bearer = strings.CutPrefix(given[0], "Bearer ")
	}
	var found any
	err := personal.ErrDenied
	if bearer {
		if webui.ReadJSON(w, r, ask) != nil {
			http.Error(w, "Invalid question", http.StatusBadRequest)
			return
		}
		found, err = answer(token)
	}
	switch {
	case err == nil:
		webui.WriteJSON(w, found)
	case errors.Is(err, personal.ErrDenied):
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "Not accepted", http.StatusUnauthorized)
	case errors.Is(err, personal.ErrInvalid):
		http.Error(w, "Not a question of this service", http.StatusForbidden)
	default:
		http.Error(w, "Choices are unavailable", http.StatusServiceUnavailable)
	}
}

func (s *Server) sameOrigin(r *http.Request) bool {
	origin := r.Header.Values("Origin")
	if len(origin) > 1 || len(origin) == 1 && origin[0] != s.origin || len(origin) == 0 && r.Method != http.MethodGet {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin"
}

func busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "Too many requests", http.StatusTooManyRequests)
}

var methods = map[string][]string{
	"/api/v1/session": {"GET"}, "/api/v1/sign-in": {"POST"}, "/api/v1/sign-out": {"POST"},
	"/api/v1/choices": {"GET", "POST"}, "/api/v1/impact": {"POST"}, "/api/v1/withdraw-all": {"POST"},
	connectionsPath: {"GET", "POST"}, withdrawPath: {"POST"},
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	allow, known := methods[r.URL.Path]
	if !known || s.relay == nil && strings.HasPrefix(r.URL.Path, connectionsPath) {
		http.NotFound(w, r)
		return
	}
	if !slices.Contains(allow, r.Method) {
		webui.RefuseMethod(w, strings.Join(allow, ", "))
		return
	}
	id := read(r, sessionCookie)
	current := s.store.find(id)
	if current == nil {
		if !s.visitors.Allow() {
			busy(w)
			return
		}
		switch r.URL.Path {
		case "/api/v1/session":
			s.offer(w, r)
		case "/api/v1/sign-in":
			s.signIn(w, r)
		default:
			s.fail(w, id, errSignedOut)
		}
		return
	}
	if !current.limit.Allow() {
		busy(w)
		return
	}
	if r.Method == http.MethodPost {
		token := r.Header.Values(webui.TokenHeader)
		// Another tab may have signed in as somebody else since this page
		// loaded. Its cookie would then arrive with this page's old token.
		if len(token) != 1 || !same(token[0], current.csrf) {
			http.Error(w, "Request refused", http.StatusForbidden)
			return
		}
	}
	switch r.URL.Path {
	case "/api/v1/session":
		webui.WriteJSON(w, page{Mode: "signed-in", Token: current.csrf, Account: current.account, Connections: s.relay != nil})
	case "/api/v1/sign-in":
		http.Error(w, "Already signed in", http.StatusConflict)
	case "/api/v1/sign-out":
		s.store.close(id)
		http.SetCookie(w, cookie(sessionCookie, "", 0))
		s.revoke(r.Context(), current)
		webui.WriteJSON(w, page{Mode: "signed-out"})
	case connectionsPath, withdrawPath:
		s.connections(w, r, id, current)
	default:
		s.personal(w, r, id, current)
	}
}

type page struct {
	Mode            string `json:"mode"`
	Token           string `json:"token,omitempty"`
	IdentitySignOut string `json:"identity_sign_out,omitempty"`
	Account         string `json:"account,omitempty"`
	Connections     bool   `json:"connections,omitempty"` // the page may offer them
}

// --- signing in and out ---

func (s *Server) offer(w http.ResponseWriter, r *http.Request) {
	id, csrf, ok := s.store.offer(read(r, signInCookie))
	if !ok {
		busy(w)
		return
	}
	http.SetCookie(w, cookie(signInCookie, id, signInLifetime))
	webui.WriteJSON(w, page{Mode: "signed-out", Token: csrf, IdentitySignOut: s.identitySignOut})
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	var request struct {
		AnotherAccount bool `json:"another_account"`
	}
	token := r.Header.Values(webui.TokenHeader)
	if len(token) != 1 || webui.ReadJSON(w, r, &request) != nil {
		http.Error(w, "Request refused", http.StatusForbidden)
		return
	}
	attempt, ok := s.store.begin(read(r, signInCookie), token[0], request.AnotherAccount)
	if !ok {
		http.Error(w, "Request refused", http.StatusForbidden)
		return
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(attempt.nonce), oauth2.S256ChallengeOption(attempt.verifier)}
	if attempt.fresh {
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	webui.WriteJSON(w, map[string]string{"next": s.oauth.AuthCodeURL(attempt.state, options...)})
}

// callback finishes a sign-in. Failures say only that it did not finish.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		webui.RefuseMethod(w, "GET")
		return
	}
	home := func(result string) {
		w.Header().Set("Location", "/"+result)
		w.WriteHeader(http.StatusSeeOther)
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	single := err == nil
	for _, values := range query {
		single = single && len(values) == 1
	}
	var attempt signIn
	if single {
		attempt, single = s.store.finish(read(r, signInCookie), query.Get("state"))
	}
	if !single {
		home("#sign-in-failed")
		return
	}
	http.SetCookie(w, cookie(signInCookie, "", 0))
	// Never replace a session that began in another tab meanwhile.
	if s.store.find(read(r, sessionCookie)) != nil {
		home("")
		return
	}
	who, tokens, err := s.exchange(r.Context(), attempt, query)
	if err != nil {
		home("#sign-in-failed")
		return
	}
	id, ok := s.store.open(who.subject, who.account, tokens)
	if !ok {
		busy(w)
		return
	}
	http.SetCookie(w, cookie(sessionCookie, id, sessionLimit))
	home("")
}

type person struct{ subject, account string }

// accountName keeps a name only if it is short, plain text. Identity adds it to
// the ID token when this app's registration asks for it.
func accountName(name string) string {
	if len(name) > 255 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return ""
	}
	return name
}

func (s *Server) exchange(ctx context.Context, attempt signIn, query url.Values) (person, *oauth2.Token, error) {
	if query.Has("error") || query.Get("code") == "" || query.Has("iss") && query.Get("iss") != s.issuer {
		return person{}, nil, errSignedOut
	}
	ctx = oidc.ClientContext(ctx, s.client)
	tokens, err := s.oauth.Exchange(ctx, query.Get("code"), oauth2.VerifierOption(attempt.verifier))
	if err != nil {
		return person{}, nil, errSignedOut
	}
	claims, err := s.idToken(ctx, tokens)
	if err != nil || !same(claims.Nonce, attempt.nonce) {
		return person{}, nil, errSignedOut
	}
	var extra struct {
		AuthTime int64  `json:"auth_time"`
		Account  string `json:"preferred_username"`
	}
	if claims.Claims(&extra) != nil || extra.AuthTime <= 0 ||
		attempt.fresh && time.Unix(extra.AuthTime, 0).Before(attempt.started.Add(-clockTolerance)) {
		return person{}, nil, errSignedOut
	}
	// The first token names both services, so neither accepts it.
	if s.relay != nil {
		if tokens, err = s.renew(ctx, tokens.RefreshToken, shieldScopes); err != nil {
			return person{}, nil, errSignedOut
		}
		if again, err := s.idToken(ctx, tokens); err != nil || !same(again.Subject, claims.Subject) {
			return person{}, nil, errSignedOut
		}
	}
	// The access token must already work for this person's own choices.
	if _, err := s.choices.View(ctx, tokens.AccessToken); err != nil {
		return person{}, nil, errSignedOut
	}
	return person{claims.Subject, accountName(extra.Account)}, tokens, nil
}

// idToken verifies the ID token and that it was issued with this access token.
func (s *Server) idToken(ctx context.Context, tokens *oauth2.Token) (*oidc.IDToken, error) {
	raw, _ := tokens.Extra("id_token").(string)
	claims, err := s.verifier.Verify(ctx, raw)
	if err != nil || len(claims.Audience) != 1 || claims.Subject == "" || claims.AccessTokenHash == "" || claims.VerifyAccessToken(tokens.AccessToken) != nil {
		return nil, errSignedOut
	}
	return claims, nil
}

// accessToken returns a current token, refreshing it when it is about to expire.
func (s *Server) accessToken(ctx context.Context, current *session) (string, error) {
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.token == nil {
		return "", errSignedOut
	}
	if s.now().Before(current.token.Expiry.Add(-refreshEarly)) {
		return current.token.AccessToken, nil
	}
	var scopes []string
	if s.relay != nil {
		scopes = shieldScopes
	}
	renewed, err := s.renewed(ctx, current, scopes)
	if err != nil {
		return "", err
	}
	current.token = renewed
	return renewed.AccessToken, nil
}

// revoke ends the refresh token at Identity. The local session is already gone,
// so a failure here never keeps anybody signed in.
func (s *Server) revoke(ctx context.Context, ended *session) {
	ended.mu.Lock()
	defer ended.mu.Unlock()
	if ended.token == nil || ended.token.RefreshToken == "" {
		return
	}
	form := url.Values{"token": {ended.token.RefreshToken}, "token_type_hint": {"refresh_token"}}
	ended.token, ended.relay = nil, nil
	request, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodPost, s.revokeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if response, err := s.client.Do(request); err == nil {
		_ = response.Body.Close()
	}
}

// --- one person's choices ---

func (s *Server) snapshot(current *session, v personal.View) webui.Snapshot {
	revision := strconv.FormatUint(v.Revision, 10)
	out := webui.Snapshot{Revision: revision, Token: current.csrf, Purposes: []webui.Purpose{}, Activity: []webui.Activity{}, ActivityRecorded: revision}
	for _, p := range choices.Registry() {
		out.Purposes = append(out.Purposes, webui.Purpose{ID: p.ID, Name: p.Name, Notice: p.Notice, Data: p.Data, Recipient: p.Recipient,
			Retention: p.Retention, NoticeVersion: p.NoticeVersion, Allowed: slices.Contains(v.Allowed, p.ID)})
	}
	decisions := slices.Clone(v.Decisions)
	slices.SortFunc(decisions, func(a, b personal.Decision) int { return cmp.Compare(b.Revision, a.Revision) })
	for _, d := range decisions {
		p, _ := choices.FindPurpose(d.Purpose)
		n := strconv.FormatUint(d.Revision, 10)
		out.Activity = append(out.Activity, webui.Activity{Sequence: n, Purpose: p.ID, Name: p.Name, Granted: d.Granted, Revision: n,
			RecordedAt: d.At.UTC().Format(time.RFC3339), SourceEffect: webui.EffectNotObserved})
	}
	return out
}

func (s *Server) personal(w http.ResponseWriter, r *http.Request, id string, current *session) {
	// Revision and notice version are part of the reviewed digest, so this
	// service does not need the separate copies that the page also sends.
	var request webui.Decision
	if r.Method == http.MethodPost && webui.ReadJSON(w, r, &request) != nil {
		s.fail(w, id, personal.ErrInvalid)
		return
	}
	ctx := r.Context()
	token, err := s.accessToken(ctx, current)
	if err != nil {
		s.fail(w, id, err)
		return
	}
	var view personal.View
	switch {
	case r.Method == http.MethodGet:
		view, err = s.choices.View(ctx, token)
	case r.URL.Path == "/api/v1/withdraw-all":
		view, err = s.choices.Withdraw(ctx, token)
	case request.Purpose == "" || request.Grant == nil:
		err = personal.ErrInvalid
	case r.URL.Path == "/api/v1/impact":
		var out webui.Explanation
		if out.Report, out.Digest, err = s.choices.Explain(ctx, token, request.Purpose, *request.Grant); err == nil {
			webui.WriteJSON(w, out)
			return
		}
	case !*request.Grant:
		view, err = s.choices.Withdraw(ctx, token, request.Purpose)
	case request.Acknowledged == nil || !*request.Acknowledged || request.Impact == nil:
		err = personal.ErrInvalid
	default:
		view, err = s.choices.Allow(ctx, token, request.Purpose, *request.Impact)
	}
	if err != nil {
		s.fail(w, id, err)
		return
	}
	webui.WriteJSON(w, s.snapshot(current, view))
}

// fail answers with fixed words. When Identity no longer accepts the person's
// access, the session ends too.
func (s *Server) fail(w http.ResponseWriter, id string, err error) {
	switch {
	case errors.Is(err, errSignedOut), errors.Is(err, personal.ErrDenied):
		s.store.close(id)
		if id != "" {
			http.SetCookie(w, cookie(sessionCookie, "", 0))
		}
		http.Error(w, "Sign in again", http.StatusUnauthorized)
	case errors.Is(err, personal.ErrInvalid):
		http.Error(w, "Invalid decision", http.StatusBadRequest)
	case errors.Is(err, personal.ErrChanged):
		http.Error(w, "Choice changed; review it again", http.StatusConflict)
	default:
		http.Error(w, "Choices are unavailable", http.StatusServiceUnavailable)
	}
}
