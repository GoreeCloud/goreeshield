//go:build linux

package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/personal"
	"github.com/GoreeCloud/goreeshield/internal/relay"
	"github.com/GoreeCloud/goreeshield/internal/webui"
)

// Connections belong to GoreeCloud Relay. This server shows a person their own
// and passes on their decision. It keeps no copy and decides nothing.
const (
	connectionsPath = "/api/v1/connections"
	withdrawPath    = "/api/v1/connections/withdraw-all"
)

// A token names one receiving service only, so each service gets its own. Both
// come from the same sign-in, by renewing it for less than it allows.
var (
	shieldScopes = []string{oidc.ScopeOpenID, identity.ReadScope, identity.WriteScope}
	relayScopes  = []string{oidc.ScopeOpenID, relay.ReadScope, relay.WriteScope}
)

// renew uses a refresh token once. Without scopes the new token allows what the
// old one did.
func (s *Server) renew(ctx context.Context, refresh string, scopes []string) (*oauth2.Token, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.oauth.Endpoint.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, personal.ErrUnavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, personal.ErrUnavailable
	}
	defer response.Body.Close()
	var out struct {
		Error   string `json:"error"`
		Access  string `json:"access_token"`
		Kind    string `json:"token_type"`
		Expires int64  `json:"expires_in"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"id_token"`
	}
	if json.NewDecoder(response.Body).Decode(&out) != nil {
		return nil, personal.ErrUnavailable
	}
	if response.StatusCode == http.StatusBadRequest && out.Error == "invalid_grant" {
		return nil, errSignedOut
	}
	if response.StatusCode != http.StatusOK || out.Access == "" || out.Expires <= 0 || !strings.EqualFold(out.Kind, "Bearer") {
		return nil, personal.ErrUnavailable
	}
	if out.Refresh == "" {
		out.Refresh = refresh
	}
	token := &oauth2.Token{AccessToken: out.Access, TokenType: "Bearer", RefreshToken: out.Refresh, Expiry: s.now().Add(time.Duration(out.Expires) * time.Second)}
	return token.WithExtra(map[string]any{"id_token": out.ID}), nil
}

// renewed also checks that the new token still belongs to the person who signed
// in. The caller holds current.mu. Identity may replace the refresh token, so this
// finishes even if the browser leaves, or the replacement would be lost.
func (s *Server) renewed(ctx context.Context, current *session, scopes []string) (*oauth2.Token, error) {
	ctx = oidc.ClientContext(context.WithoutCancel(ctx), s.client)
	token, err := s.renew(ctx, current.token.RefreshToken, scopes)
	if errors.Is(err, errSignedOut) {
		current.token, current.relay = nil, nil
	}
	if err != nil {
		return nil, err
	}
	claims, err := s.idToken(ctx, token)
	if err != nil || !same(claims.Subject, current.subject) {
		current.token, current.relay = nil, nil
		return nil, errSignedOut
	}
	return token, nil
}

// relayToken returns a token that only Relay accepts.
func (s *Server) relayToken(ctx context.Context, current *session) (string, error) {
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.token == nil {
		return "", errSignedOut
	}
	if current.relay == nil || !s.now().Before(current.relay.Expiry.Add(-refreshEarly)) {
		token, err := s.renewed(ctx, current, relayScopes)
		if err != nil {
			return "", err
		}
		current.token.RefreshToken = token.RefreshToken
		current.relay = token
	}
	return current.relay.AccessToken, nil
}

type connection struct {
	ID          string `json:"id"`
	Revision    string `json:"revision"`
	Source      string `json:"source"`
	App         string `json:"app"`
	Place       string `json:"place"`
	PlaceKind   string `json:"place_kind"`
	What        string `json:"what"`
	When        string `json:"when"`
	Kept        string `json:"kept"`
	KeptHours   int    `json:"kept_hours"`
	Destination string `json:"destination"`
	Described   bool   `json:"described"`
	Allowed     bool   `json:"allowed"`
	Paused      bool   `json:"paused"`
	LastEvent   string `json:"last_event"`
	LastAt      string `json:"last_at"`
}

type connectionEvent struct {
	ID    string `json:"id"`
	Event string `json:"event"`
	App   string `json:"app"`
	Place string `json:"place"`
	At    string `json:"at"`
}

type connectionsPage struct {
	Connections  []connection      `json:"connections"`
	Activity     []connectionEvent `json:"activity"` // newest first
	ActivityMore bool              `json:"activity_more"`
}

// names falls back to Relay's technical names when nobody described a connection.
func names(n relay.Notice, source, subscriber string) (app, place string) {
	if n.App == "" {
		return source, subscriber
	}
	return n.App, n.Place
}

func (s *Server) readConnections(ctx context.Context, token string) (connectionsPage, error) {
	out := connectionsPage{Connections: []connection{}, Activity: []connectionEvent{}}
	list, err := s.relay.Connections(ctx, token)
	if err != nil {
		return out, err
	}
	history, more, err := s.relay.History(ctx, token)
	if err != nil {
		return out, err
	}
	for _, c := range list {
		app, place := names(c.Notice, c.Source, c.Subscriber)
		out.Connections = append(out.Connections, connection{ID: strconv.FormatInt(c.ID, 10), Revision: strconv.FormatInt(c.Revision, 10), Source: c.Source,
			App: app, Place: place, PlaceKind: c.Notice.PlaceKind, What: c.Notice.What, When: c.Notice.When, Kept: c.Notice.Kept, KeptHours: c.KeptHours,
			Destination: c.Destination, Described: c.Notice.App != "", Allowed: c.Consent, Paused: !c.Enabled, LastEvent: c.LastEvent, LastAt: c.LastAt.UTC().Format(time.RFC3339)})
	}
	for _, e := range history {
		app, place := names(e.Notice, e.Source, e.Subscriber)
		out.Activity = append(out.Activity, connectionEvent{ID: strconv.FormatInt(e.ID, 10), Event: e.Event, App: app, Place: place, At: e.At.UTC().Format(time.RFC3339)})
	}
	out.ActivityMore = more
	return out, nil
}

// connections shows a person's connections, and records one decision first when
// asked to. Relay checks again that the connection is theirs and unchanged.
func (s *Server) connections(w http.ResponseWriter, r *http.Request, id string, current *session) {
	var act func(ctx context.Context, token string) error
	if r.Method == http.MethodPost {
		var ask struct {
			ID           string `json:"id"`
			Revision     string `json:"revision"`
			Allow        *bool  `json:"allow"`
			Acknowledged *bool  `json:"acknowledged"`
		}
		if webui.ReadJSON(w, r, &ask) != nil {
			s.fail(w, id, personal.ErrInvalid)
			return
		}
		if r.URL.Path == withdrawPath {
			act = s.relay.WithdrawAll
		} else {
			number, err := strconv.ParseInt(ask.ID, 10, 64)
			revision, err2 := strconv.ParseInt(ask.Revision, 10, 64)
			if err != nil || err2 != nil || number < 1 || revision < 1 || ask.Allow == nil || *ask.Allow && (ask.Acknowledged == nil || !*ask.Acknowledged) {
				s.fail(w, id, personal.ErrInvalid)
				return
			}
			act = func(ctx context.Context, token string) error {
				if *ask.Allow {
					return s.relay.Allow(ctx, token, number, revision)
				}
				return s.relay.Withdraw(ctx, token, number)
			}
		}
	}
	var out connectionsPage
	run := func() error {
		token, err := s.relayToken(r.Context(), current)
		if err == nil && act != nil {
			if err = act(r.Context(), token); err == nil {
				act = nil // never twice
			}
		}
		if err == nil {
			out, err = s.readConnections(r.Context(), token)
		}
		return err
	}
	err := run()
	if errors.Is(err, relay.ErrRefused) {
		// Perhaps the person is no longer signed in. Only Identity can say so, and a
		// new token asks it. If it still accepts them, Relay's refusal signs nobody out.
		current.mu.Lock()
		current.relay = nil
		current.mu.Unlock()
		err = run()
	}
	switch {
	case err == nil:
		webui.WriteJSON(w, out)
	case errors.Is(err, relay.ErrChanged):
		s.fail(w, id, personal.ErrChanged)
	case errors.Is(err, relay.ErrUnavailable):
		s.fail(w, id, personal.ErrUnavailable)
	default:
		s.fail(w, id, err)
	}
}
