package preview

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/webui"
)

const (
	host    = "127.0.0.1:43210"
	origin  = "http://" + host
	metrics = "demo-local-metrics"
	remote  = "demo-remote-assistance"
)

type session struct {
	t     *testing.T
	h     *Handler
	token string
}

func newSession(t *testing.T) *session {
	t.Helper()
	h, err := New(host, map[string][]byte{"/": []byte("<html>synthetic</html>"), "/assets/app.js": []byte("test")})
	if err != nil {
		t.Fatal(err)
	}
	return &session{t, h, h.token}
}

func (s *session) call(method, path, body, from, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Host = host
	r.URL.Scheme, r.URL.Host = "", ""
	if from != "" {
		r.Header.Set("Origin", from)
	}
	if token != "" {
		r.Header.Set("X-GoreeShield-Token", token)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w
}

func (s *session) post(path, body string) *httptest.ResponseRecorder {
	return s.call("POST", path, body, origin, s.token)
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *session) read() snapshot {
	s.t.Helper()
	return decode[snapshot](s.t, s.call("GET", choicesPath, "", "", ""))
}

func (s *session) explain(id, rev string) explanation {
	s.t.Helper()
	return decode[explanation](s.t, s.post(impactPath, fmt.Sprintf(`{"purpose":%q,"grant":true,"revision":%q}`, id, rev)))
}

func grantBody(id, rev, digest string) string {
	return fmt.Sprintf(`{"purpose":%q,"notice_version":"1","grant":true,"acknowledged":true,"revision":%q,"impact":%q}`, id, rev, digest)
}

func withdrawBody(id, rev string) string {
	return fmt.Sprintf(`{"purpose":%q,"notice_version":"1","grant":false,"acknowledged":false,"revision":%q}`, id, rev)
}

func (s *session) grant(id string) snapshot {
	s.t.Helper()
	rev := s.read().Revision
	return decode[snapshot](s.t, s.post(choicesPath, grantBody(id, rev, s.explain(id, rev).Digest)))
}

func (s *session) expect(want int, w *httptest.ResponseRecorder) {
	s.t.Helper()
	if w.Code != want {
		s.t.Fatalf("status %d, want %d: %s", w.Code, want, w.Body.String())
	}
}

func TestPreviewDecisionLifecycle(t *testing.T) {
	s := newSession(t)
	first := s.read()
	if first.Revision != "0" || len(first.Token) != 64 || first.Purposes[0].Allowed || first.Activity == nil || len(first.Activity) != 0 {
		t.Fatal("not an empty default-deny session")
	}
	grant := grantBody(metrics, "0", s.explain(metrics, "0").Digest)
	for name, tc := range map[string]struct {
		origin, token, body string
		status              int
	}{
		"no origin":       {"", s.token, grant, 403},
		"foreign origin":  {"https://evil.invalid", s.token, grant, 403},
		"bad token":       {origin, "bad", grant, 403},
		"no token":        {origin, "", grant, 403},
		"unacknowledged":  {origin, s.token, strings.Replace(grant, `"acknowledged":true`, `"acknowledged":false`, 1), 400},
		"case alias":      {origin, s.token, strings.Replace(grant, `"grant":true`, `"grant":false,"Grant":true`, 1), 400},
		"unknown field":   {origin, s.token, strings.Replace(grant, `{`, `{"subject":"someone",`, 1), 400},
		"trailing object": {origin, s.token, grant + `{}`, 400},
		"unknown purpose": {origin, s.token, strings.Replace(grant, metrics, "other", 1), 400},
		"old notice":      {origin, s.token, strings.Replace(grant, `"notice_version":"1"`, `"notice_version":"0"`, 1), 400},
		"oversized":       {origin, s.token, strings.Repeat(" ", 4097), 400},
		"empty":           {origin, s.token, "", 400},
	} {
		if w := s.call("POST", choicesPath, tc.body, tc.origin, tc.token); w.Code != tc.status {
			t.Fatal(name, w.Code)
		}
	}
	if s.read().Revision != "0" {
		t.Fatal("a refused request changed state")
	}
	yes := decode[snapshot](t, s.post(choicesPath, grant))
	if yes.Revision != "1" || !yes.Purposes[0].Allowed || yes.Purposes[1].Allowed {
		t.Fatal("grant failed")
	}
	s.expect(409, s.post(choicesPath, grant))
	no := decode[snapshot](t, s.post(choicesPath, withdrawBody(metrics, "1")))
	if no.Revision != "2" || no.Purposes[0].Allowed {
		t.Fatal("withdrawal failed")
	}
	fresh := newSession(t)
	if fresh.read().Purposes[0].Allowed || fresh.token == s.token {
		t.Fatal("session reset failed")
	}
}

func TestGrantRequiresTheReviewedImpact(t *testing.T) {
	s := newSession(t)
	reviewed := s.explain(metrics, "0")
	if !reviewed.Report.AllowedAfter || reviewed.Report.StartsProcessing || s.read().Revision != "0" {
		t.Fatal("explaining a choice must not record it")
	}
	missing := `{"purpose":"demo-local-metrics","notice_version":"1","grant":true,"acknowledged":true,"revision":"0"}`
	s.expect(400, s.post(choicesPath, missing))
	s.expect(409, s.post(choicesPath, grantBody(metrics, "0", "")))
	s.expect(409, s.post(choicesPath, grantBody(metrics, "0", strings.Repeat("0", 64))))
	s.expect(409, s.post(choicesPath, grantBody(remote, "0", reviewed.Digest)))

	// Another choice lands between review and confirmation. Rewriting only the
	// revision must not revive the old explanation.
	s.grant(remote)
	s.expect(409, s.post(choicesPath, grantBody(metrics, "0", reviewed.Digest)))
	s.expect(409, s.post(choicesPath, grantBody(metrics, "1", reviewed.Digest)))
	if s.read().Purposes[0].Allowed {
		t.Fatal("unreviewed grant recorded")
	}
	if !s.grant(metrics).Purposes[0].Allowed {
		t.Fatal("fresh review was refused")
	}
	// A withdrawal is never made conditional on a review.
	s.expect(400, s.post(choicesPath, strings.Replace(withdrawBody(metrics, "2"), `}`, `,"impact":"x"}`, 1)))
	s.expect(200, s.post(choicesPath, withdrawBody(metrics, "2")))
}

func TestImpactRequestBoundary(t *testing.T) {
	s := newSession(t)
	good := `{"purpose":"demo-local-metrics","grant":true,"revision":"0"}`
	s.expect(403, s.call("POST", impactPath, good, "", s.token))
	s.expect(403, s.call("POST", impactPath, good, origin, "bad"))
	s.expect(405, s.call("GET", impactPath, "", "", ""))
	s.expect(409, s.post(impactPath, strings.Replace(good, `"0"`, `"9"`, 1)))
	for _, body := range []string{
		strings.Replace(good, metrics, "private-name", 1), strings.Replace(good, `"grant":true,`, "", 1),
		strings.Replace(good, `{`, `{"extra":1,`, 1), `[]`, `null`,
	} {
		w := s.post(impactPath, body)
		s.expect(400, w)
		if strings.Contains(w.Body.String(), "private-name") {
			t.Fatal("refusal echoed request content")
		}
	}
}

func TestWithdrawAllIsAtomicAndRecorded(t *testing.T) {
	s := newSession(t)
	s.expect(405, s.call("GET", withdrawAllPath, "", "", ""))
	s.expect(403, s.call("POST", withdrawAllPath, `{"revision":"0"}`, "https://evil.invalid", s.token))
	if none := decode[snapshot](t, s.post(withdrawAllPath, `{"revision":"0"}`)); none.Revision != "0" || len(none.Activity) != 0 {
		t.Fatal("nothing to withdraw must record nothing")
	}
	s.grant(metrics)
	s.grant(remote)
	s.expect(409, s.post(withdrawAllPath, `{"revision":"1"}`))
	if !s.h.state.Allowed(metrics) || !s.h.state.Allowed(remote) {
		t.Fatal("stale request partially applied")
	}
	saved := s.h.state.Revision
	s.h.state.Revision = ^uint64(0) - 1 // room for one of the two withdrawals
	s.expect(409, s.post(withdrawAllPath, `{"revision":"18446744073709551614"}`))
	if !s.h.state.Allowed(metrics) || !s.h.state.Allowed(remote) || len(s.h.activity) != 2 {
		t.Fatal("failed request partially applied")
	}
	s.h.state.Revision = saved
	done := decode[snapshot](t, s.post(withdrawAllPath, `{"revision":"2"}`))
	if done.Revision != "4" || done.Purposes[0].Allowed || done.Purposes[1].Allowed || len(done.Activity) != 4 || done.ActivityRecorded != "4" {
		t.Fatal("not everything was withdrawn", done)
	}
}

func TestActivityIsBoundedNewestFirstAndSeparateFromEffect(t *testing.T) {
	s := newSession(t)
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s.h.now = func() time.Time { at = at.Add(time.Second); return at }
	s.grant(metrics)
	for i := 1; i < maxActivity+5; i++ {
		s.expect(200, s.post(choicesPath, withdrawBody(metrics, fmt.Sprint(i))))
	}
	got := s.read()
	if len(got.Activity) != maxActivity || got.ActivityRecorded != fmt.Sprint(maxActivity+5) {
		t.Fatal("activity not bounded or truncation hidden", len(got.Activity), got.ActivityRecorded)
	}
	if got.Activity[0].Sequence != fmt.Sprint(maxActivity+5) || got.Activity[0].Revision != got.Revision {
		t.Fatal("newest decision is not first", got.Activity[0])
	}
	for _, a := range got.Activity {
		if a.SourceEffect != webui.EffectNotObserved {
			t.Fatal("activity claimed an observed effect")
		}
	}
	// The response must not alias the session's own history.
	got.Activity[0].Granted = true
	if s.read().Activity[0].Granted {
		t.Fatal("snapshot aliases session history")
	}
}

func TestPreviewNetworkBoundary(t *testing.T) {
	s := newSession(t)
	for _, tc := range []struct {
		host, remote, path, method, site string
		code                             int
	}{
		{host, "127.0.0.1:1234", "/", "GET", "", 200},
		{host, "127.0.0.1:1234", "/assets/app.js", "HEAD", "same-origin", 200},
		{host, "127.0.0.1:1234", "/", "GET", "cross-site", 403},
		{host, "127.0.0.1:1234", choicesPath, "GET", "same-site", 403},
		{"evil.invalid", "127.0.0.1:1234", "/", "GET", "", 403},
		{"localhost:43210", "127.0.0.1:1234", "/", "GET", "", 403},
		{host, "192.0.2.5:1234", "/", "GET", "", 403},
		{host, "127.0.0.1:1234", choicesPath + "?x=1", "GET", "", 403},
		{host, "127.0.0.1:1234", "/private", "GET", "", 404},
		{host, "127.0.0.1:1234", "/", "POST", "", 405},
		{host, "127.0.0.1:1234", choicesPath, "OPTIONS", "", 405},
		{host, "127.0.0.1:1234", choicesPath, "DELETE", "", 405},
	} {
		r := httptest.NewRequest(tc.method, "http://"+host+tc.path, nil)
		r.URL.Scheme, r.URL.Host = "", ""
		r.Host = tc.host
		r.RemoteAddr = tc.remote
		if tc.site != "" {
			r.Header.Set("Sec-Fetch-Site", tc.site)
		}
		w := httptest.NewRecorder()
		s.h.ServeHTTP(w, r)
		if w.Code != tc.code || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatal(tc, w.Code)
		}
	}
	for _, bad := range []string{"0.0.0.0:8080", "[::1]:8080", "localhost:8080", "127.0.0.1:0", "127.0.0.1:08080", "127.0.0.1"} {
		if _, err := New(bad, map[string][]byte{"/": []byte("index")}); err == nil {
			t.Fatal("unexpected bind permitted", bad)
		}
	}
	for _, bad := range []string{"/assets/x.map", "/assets/a/b.js", "/secret", "/assets/../x.js"} {
		if _, err := New(host, map[string][]byte{"/": []byte("index"), bad: nil}); err == nil {
			t.Fatal("unexpected asset permitted", bad)
		}
	}
}
