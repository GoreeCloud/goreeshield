// Package preview exposes disposable synthetic Choices state only.
package preview

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/impact"
)

const (
	choicesPath     = "/api/v1/choices"
	impactPath      = "/api/v1/impact"
	withdrawAllPath = "/api/v1/withdraw-all"

	maxAssets   = 8 * 1024 * 1024
	maxRequest  = 4096
	maxActivity = 50

	// A recorded choice is not evidence that any application acted on it.
	effectNotObserved = "not_observed"
)

type asset struct {
	body []byte
	mime string
}

// Handler holds one disposable session. Nothing is read from or written to the
// persistent choice store, and all state is lost when the process exits.
type Handler struct {
	mu                  sync.Mutex
	state               choices.State
	activity            []activity // oldest first, bounded by maxActivity
	recorded            uint64     // total decisions, including any dropped entries
	now                 func() time.Time
	token, host, origin string
	assets              map[string]asset
}

type purpose struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Notice        string `json:"notice"`
	Data          string `json:"data"`
	Recipient     string `json:"recipient"`
	Retention     string `json:"retention"`
	NoticeVersion string `json:"notice_version"`
	Allowed       bool   `json:"allowed"`
}

// activity separates the decision from its effect. It is history for the
// person using this session; it can never restore an earlier permission.
type activity struct {
	Sequence     string `json:"sequence"`
	Purpose      string `json:"purpose"`
	Name         string `json:"name"`
	Granted      bool   `json:"granted"`
	Revision     string `json:"revision"`
	RecordedAt   string `json:"recorded_at"`
	SourceEffect string `json:"source_effect"`
}

type snapshot struct {
	Revision         string     `json:"revision"`
	Token            string     `json:"token"`
	Purposes         []purpose  `json:"purposes"`
	Activity         []activity `json:"activity"`
	ActivityRecorded string     `json:"activity_recorded"`
}

type explanation struct {
	Report impact.Report `json:"report"`
	Digest string        `json:"digest"`
}

type mutation struct {
	Purpose       string  `json:"purpose"`
	NoticeVersion string  `json:"notice_version"`
	Grant         *bool   `json:"grant"`
	Acknowledged  *bool   `json:"acknowledged"`
	Revision      string  `json:"revision"`
	Impact        *string `json:"impact"`
}

type proposal struct {
	Purpose  string `json:"purpose"`
	Grant    *bool  `json:"grant"`
	Revision string `json:"revision"`
}

type withdrawal struct {
	Revision string `json:"revision"`
}

// refusal is a fixed public message. It never echoes request or state content.
type refusal struct {
	status  int
	message string
}

var (
	errRefused = &refusal{http.StatusForbidden, "Preview request refused"}
	errInvalid = &refusal{http.StatusBadRequest, "Invalid decision"}
	errStale   = &refusal{http.StatusConflict, "Choice changed; review it again"}
	errDenied  = &refusal{http.StatusConflict, "Decision refused"}
)

func New(host string, files map[string][]byte) (*Handler, error) {
	ip, port, err := net.SplitHostPort(host)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || ip != "127.0.0.1" || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return nil, errors.New("preview requires a numeric loopback address")
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	h := &Handler{state: choices.EmptyState(), now: time.Now, token: hex.EncodeToString(key[:]), host: host, origin: "http://" + host, assets: map[string]asset{}}
	total := 0
	for name, data := range files {
		mime := ""
		switch {
		case name == "/":
			mime = "text/html; charset=utf-8"
		case strings.HasPrefix(name, "/assets/") && strings.Count(name, "/") == 2 && strings.HasSuffix(name, ".js"):
			mime = "text/javascript; charset=utf-8"
		case strings.HasPrefix(name, "/assets/") && strings.Count(name, "/") == 2 && strings.HasSuffix(name, ".css"):
			mime = "text/css; charset=utf-8"
		case strings.HasPrefix(name, "/assets/") && strings.Count(name, "/") == 2 && strings.HasSuffix(name, ".svg"):
			mime = "image/svg+xml"
		default:
			return nil, errors.New("unexpected preview asset")
		}
		total += len(data)
		if total > maxAssets {
			return nil, errors.New("preview assets exceed bound")
		}
		h.assets[name] = asset{bytes.Clone(data), mime}
	}
	if _, ok := h.assets["/"]; !ok {
		return nil, errors.New("missing preview index")
	}
	return h, nil
}

// snapshot requires h.mu. The result shares no mutable memory with h.
func (h *Handler) snapshot() snapshot {
	out := snapshot{Revision: revision(h.state), Token: h.token, Purposes: []purpose{}, Activity: slices.Clone(h.activity), ActivityRecorded: strconv.FormatUint(h.recorded, 10)}
	for _, p := range choices.Registry() {
		out.Purposes = append(out.Purposes, purpose{p.ID, p.Name, p.Notice, p.Data, p.Recipient, p.Retention, p.NoticeVersion, h.state.Allowed(p.ID)})
	}
	slices.Reverse(out.Activity)
	if out.Activity == nil {
		out.Activity = []activity{}
	}
	return out
}

func revision(s choices.State) string { return strconv.FormatUint(s.Revision, 10) }

// record requires h.mu and must follow a successful state transition.
func (h *Handler) record(p choices.Purpose, granted bool, rev uint64, at time.Time) {
	h.recorded++
	h.activity = append(h.activity, activity{
		Sequence: strconv.FormatUint(h.recorded, 10), Purpose: p.ID, Name: p.Name,
		Granted: granted, Revision: strconv.FormatUint(rev, 10),
		RecordedAt: at.Format(time.RFC3339), SourceEffect: effectNotObserved,
	})
	if len(h.activity) > maxActivity {
		h.activity = slices.Delete(h.activity, 0, len(h.activity)-maxActivity)
	}
}

func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	headers(w)
	if !h.local(r) {
		http.Error(w, errRefused.message, errRefused.status)
		return
	}
	switch r.URL.Path {
	case choicesPath:
		switch r.Method {
		case http.MethodGet:
			h.mu.Lock()
			current := h.snapshot()
			h.mu.Unlock()
			respond(w, current, nil)
		case http.MethodPost:
			post(h, w, r, h.decide)
		default:
			refuseMethod(w, "GET, POST")
		}
	case impactPath:
		if r.Method != http.MethodPost {
			refuseMethod(w, "POST")
			return
		}
		post(h, w, r, h.explain)
	case withdrawAllPath:
		if r.Method != http.MethodPost {
			refuseMethod(w, "POST")
			return
		}
		post(h, w, r, h.withdrawAll)
	default:
		h.serveAsset(w, r)
	}
}

// local rejects anything that did not come from this exact loopback origin.
func (h *Handler) local(r *http.Request) bool {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || peer != "127.0.0.1" || r.Host != h.host || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.IsAbs() {
		return false
	}
	origin := r.Header.Values("Origin")
	if len(origin) > 1 || (len(origin) == 1 && origin[0] != h.origin) {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site != "cross-site" && site != "same-site"
}

func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		refuseMethod(w, "GET, HEAD")
		return
	}
	a, ok := h.assets[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", a.mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(a.body)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(a.body)
	}
}

func refuseMethod(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func respond(w http.ResponseWriter, value any, refused *refusal) {
	if refused != nil {
		http.Error(w, refused.message, refused.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// post authenticates the page (not a person), strictly decodes one bounded
// JSON object, then runs action. The session lock is held only inside action,
// so a slow reader cannot delay another decision such as a withdrawal.
func post[Request, Response any](h *Handler, w http.ResponseWriter, r *http.Request, action func(Request) (Response, *refusal)) {
	token := r.Header.Values("X-Preview-Token")
	if len(r.Header.Values("Origin")) != 1 || len(token) != 1 || subtle.ConstantTimeCompare([]byte(token[0]), []byte(h.token)) != 1 || r.Header.Get("Content-Type") != "application/json" {
		respond(w, nil, errRefused)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if err != nil || choices.ValidateUniqueJSON(raw) != nil {
		respond(w, nil, errInvalid)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var request Request
	if dec.Decode(&request) != nil {
		respond(w, nil, errInvalid)
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		respond(w, nil, errInvalid)
		return
	}
	result, refused := action(request)
	respond(w, result, refused)
}

// explain evaluates a proposal against a copy. It records nothing.
func (h *Handler) explain(p proposal) (explanation, *refusal) {
	if _, ok := choices.FindPurpose(p.Purpose); !ok || p.Grant == nil {
		return explanation{}, errInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.Revision != revision(h.state) {
		return explanation{}, errStale
	}
	report, err := impact.Evaluate(h.state, p.Purpose, *p.Grant, h.now().UTC())
	if err != nil {
		return explanation{}, errDenied
	}
	digest, err := report.Digest()
	if err != nil {
		return explanation{}, errDenied
	}
	return explanation{report, digest}, nil
}

// decide records one choice. A grant must name the exact explanation that was
// reviewed. A withdrawal needs no review, so it stays as easy as possible.
func (h *Handler) decide(m mutation) (snapshot, *refusal) {
	p, ok := choices.FindPurpose(m.Purpose)
	if !ok || m.Grant == nil || m.Acknowledged == nil || p.NoticeVersion != m.NoticeVersion || *m.Acknowledged != *m.Grant || (m.Impact != nil) != *m.Grant {
		return snapshot{}, errInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if m.Revision != revision(h.state) {
		return snapshot{}, errStale
	}
	at := h.now().UTC()
	var err error
	if *m.Grant {
		report, evaluateErr := impact.Evaluate(h.state, p.ID, true, at)
		if evaluateErr != nil {
			return snapshot{}, errDenied
		}
		if !report.Matches(*m.Impact) {
			return snapshot{}, errStale
		}
		err = h.state.Grant(p.ID, m.NoticeVersion, *m.Acknowledged, at)
	} else {
		err = h.state.Withdraw(p.ID, at)
	}
	if err != nil {
		return snapshot{}, errDenied
	}
	h.record(p, *m.Grant, h.state.Revision, at)
	return h.snapshot(), nil
}

// withdrawAll turns off every allowed purpose or changes nothing at all.
func (h *Handler) withdrawAll(request withdrawal) (snapshot, *refusal) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if request.Revision != revision(h.state) {
		return snapshot{}, errStale
	}
	at := h.now().UTC()
	next := h.state
	next.Choices = maps.Clone(h.state.Choices)
	type change struct {
		purpose  choices.Purpose
		revision uint64
	}
	var changes []change
	for _, p := range choices.Registry() {
		if !next.Allowed(p.ID) {
			continue
		}
		if next.Withdraw(p.ID, at) != nil {
			return snapshot{}, errDenied
		}
		changes = append(changes, change{p, next.Revision})
	}
	h.state = next
	for _, c := range changes {
		h.record(c.purpose, false, c.revision, at)
	}
	return h.snapshot(), nil
}
