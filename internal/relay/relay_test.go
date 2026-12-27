package relay

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fake(t *testing.T, h http.HandlerFunc) *Client {
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	c, err := New(s.URL, roots)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTheWholeListOrNothing(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" {
			t.Error("no token")
		}
		switch r.URL.RawQuery {
		case "limit=100":
			_, _ = w.Write([]byte(`{"items":[{"id":1}],"next":1}`))
		case "limit=100&after=1":
			_, _ = w.Write([]byte(`{"items":[{"id":2}],"next":null}`))
		default:
			t.Error(r.URL)
		}
	})
	if list, err := c.Connections(t.Context(), "t"); err != nil || len(list) != 2 || list[1].ID != 2 {
		t.Error(list, err)
	}
	endless := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"items":[{"id":1}],"next":1}`)) })
	if list, err := endless.Connections(t.Context(), "t"); !errors.Is(err, ErrUnavailable) || list != nil {
		t.Error("showed a part as if it were everything", err)
	}
}

func TestBadAnswersAreNotDecisions(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"refused":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) },
		"denied":   func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) },
		"down":     func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) },
		"not json": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"empty":    func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) },
		"too long": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"consent":true,"items":[],"withdrawn":1,"x":"` + strings.Repeat("x", maxReply) + `"}`))
		},
	} {
		c := fake(t, h)
		if err := c.Allow(t.Context(), "t", 1, 1); !errors.Is(err, ErrUnavailable) {
			t.Error(name, "allow", err)
		}
		if err := c.Withdraw(t.Context(), "t", 1); !errors.Is(err, ErrUnavailable) {
			t.Error(name, "withdraw", err)
		}
		if err := c.WithdrawAll(t.Context(), "t"); !errors.Is(err, ErrUnavailable) {
			t.Error(name, "withdraw all", err)
		}
		if _, err := c.Connections(t.Context(), "t"); !errors.Is(err, ErrUnavailable) {
			t.Error(name, "list", err)
		}
		if _, _, err := c.History(t.Context(), "t"); !errors.Is(err, ErrUnavailable) {
			t.Error(name, "history", err)
		}
	}
	// The opposite of what was asked is not success.
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"consent":true}`)) })
	if err := c.Withdraw(t.Context(), "t", 1); !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
	gone := fake(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	if err := gone.Allow(t.Context(), "t", 1, 1); !errors.Is(err, ErrChanged) {
		t.Error(err)
	}
	if _, err := gone.Connections(t.Context(), "t"); !errors.Is(err, ErrUnavailable) {
		t.Error("a missing list looks like a changed connection", err)
	}
}
