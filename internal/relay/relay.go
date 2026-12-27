// Package relay is a client for the consent API of one GoreeCloud Relay. It acts
// only for the person whose access token it is given, and keeps nothing.
//
// The contract is docs/MANAGEMENT.md in GoreeCloud/relay.
package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Names approved by the founder on December 26, 2026.
const (
	Audience   = "relay-api"
	ReadScope  = "relay.consents.read"
	WriteScope = "relay.consents.write"
)

var (
	ErrConfiguration = errors.New("invalid Relay address")
	ErrUnavailable   = errors.New("Relay is unavailable")
	// ErrRefused is also ErrUnavailable: Relay does not accept the token.
	ErrRefused = fmt.Errorf("%w: sign-in refused", ErrUnavailable)
	// ErrChanged: the connection is not what the person was shown, or no longer theirs.
	ErrChanged = errors.New("the connection changed")
)

const (
	timeout  = 10 * time.Second
	maxReply = 1 << 20
	pageSize = 100
	maxPages = 5
)

// Notice is what the operator wrote for people to read.
type Notice struct {
	App       string `json:"app"`
	Place     string `json:"place"`
	PlaceKind string `json:"place_kind"`
	What      string `json:"what"`
	When      string `json:"when"`
	Kept      string `json:"kept"`
}

// Connection is something that a person can allow or withdraw.
type Connection struct {
	ID          int64     `json:"id"`
	Source      string    `json:"source"`
	Subscriber  string    `json:"subscriber"`
	Destination string    `json:"destination"`
	Enabled     bool      `json:"enabled"`
	Consent     bool      `json:"consent"`
	Revision    int64     `json:"revision"`
	Notice      Notice    `json:"notice"`
	KeptHours   int       `json:"kept_hours"`
	LastEvent   string    `json:"last_event"`
	LastAt      time.Time `json:"last_at"`
}

// Event is one entry of a person's history.
type Event struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	Connection int64     `json:"connection_id"`
	Event      string    `json:"event"`
	Source     string    `json:"source"`
	Subscriber string    `json:"subscriber"`
	Notice     Notice    `json:"notice"`
}

type Client struct {
	base string
	http *http.Client
}

// New accepts an exact HTTPS origin. Nil roots means the system roots.
func New(address string, roots *x509.CertPool) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || address != "https://"+u.Host || u.Host != strings.ToLower(u.Host) {
		return nil, ErrConfiguration
	}
	return &Client{address, &http.Client{Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// No proxy: this connection carries a person's token.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: timeout,
			ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute}}}, nil
}

func (c *Client) call(ctx context.Context, token, method, path string, body, out any) error {
	var sent io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return ErrUnavailable
		}
		sent = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, sent)
	if err != nil {
		return ErrUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return ErrUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusConflict:
		return ErrChanged
	case http.StatusUnauthorized:
		return ErrRefused
	default:
		return ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReply+1))
	if err != nil || len(raw) > maxReply || json.Unmarshal(raw, out) != nil {
		return ErrUnavailable
	}
	return nil
}

type page[T any] struct {
	Items []T    `json:"items"`
	Next  *int64 `json:"next"`
}

// Connections returns everything the person can decide about. It never returns a
// part of the list, because a missing connection would look like nothing is sent.
func (c *Client) Connections(ctx context.Context, token string) ([]Connection, error) {
	all, after := []Connection{}, ""
	for range maxPages {
		var p page[Connection]
		if err := c.call(ctx, token, http.MethodGet, "/v1/consents?limit="+strconv.Itoa(pageSize)+after, nil, &p); err != nil {
			return nil, readError(err)
		}
		if p.Items == nil {
			return nil, ErrUnavailable
		}
		all = append(all, p.Items...)
		if p.Next == nil {
			return all, nil
		}
		after = "&after=" + strconv.FormatInt(*p.Next, 10)
	}
	return nil, ErrUnavailable
}

// History returns the latest events, newest first, and whether there are more.
func (c *Client) History(ctx context.Context, token string) ([]Event, bool, error) {
	var p page[Event]
	if err := c.call(ctx, token, http.MethodGet, "/v1/consent-history?limit="+strconv.Itoa(pageSize), nil, &p); err != nil {
		return nil, false, readError(err)
	}
	if p.Items == nil {
		return nil, false, ErrUnavailable
	}
	return p.Items, p.Next != nil, nil
}

// readError: a list cannot have changed, so "not found" means the wrong address.
func readError(err error) error {
	if errors.Is(err, ErrChanged) {
		return ErrUnavailable
	}
	return err
}

// Allow records consent for exactly the revision that the person was shown.
func (c *Client) Allow(ctx context.Context, token string, id, revision int64) error {
	return c.decide(ctx, token, id, map[string]any{"consent": true, "revision": revision}, true)
}

// Withdraw always works, whatever changed meanwhile.
func (c *Client) Withdraw(ctx context.Context, token string, id int64) error {
	return c.decide(ctx, token, id, map[string]any{"consent": false}, false)
}

func (c *Client) decide(ctx context.Context, token string, id int64, body any, want bool) error {
	var out struct {
		Consent *bool `json:"consent"`
	}
	if err := c.call(ctx, token, http.MethodPut, "/v1/consents/"+strconv.FormatInt(id, 10), body, &out); err != nil {
		return err
	}
	if out.Consent == nil || *out.Consent != want {
		return ErrUnavailable
	}
	return nil
}

func (c *Client) WithdrawAll(ctx context.Context, token string) error {
	var out struct {
		Withdrawn *int `json:"withdrawn"`
	}
	if err := c.call(ctx, token, http.MethodDelete, "/v1/consents", nil, &out); err != nil {
		return readError(err)
	}
	if out.Withdrawn == nil {
		return ErrUnavailable
	}
	return nil
}
