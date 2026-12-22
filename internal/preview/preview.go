// Package preview exposes disposable synthetic Choices state only.
package preview

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/impact"
	"github.com/GoreeCloud/goreeshield/internal/webui"
)

const (
	choicesPath     = "/api/v1/choices"
	impactPath      = "/api/v1/impact"
	sessionPath     = "/api/v1/session"
	withdrawAllPath = "/api/v1/withdraw-all"

	maxActivity = 50
)

// Handler holds one disposable session. Nothing is read from or written to the
// persistent choice store, and all state is lost when the process exits.
type Handler struct {
	mu                  sync.Mutex
	state               choices.State
	activity            []activity // oldest first, bounded by maxActivity
	recorded            uint64     // total decisions, including any dropped entries
	now                 func() time.Time
	token, host, origin string
	assets              webui.Assets
}

type (
	purpose     = webui.Purpose
	activity    = webui.Activity
	snapshot    = webui.Snapshot
	explanation = webui.Explanation
	mutation    = webui.Decision
)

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
	assets, err := webui.NewAssets(files)
	if err != nil {
		return nil, err
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	h := &Handler{state: choices.EmptyState(), now: time.Now, token: hex.EncodeToString(key[:]), host: host, origin: "http://" + host, assets: assets}
	return h, nil
}

// snapshot requires h.mu. The result shares no mutable memory with h.
func (h *Handler) snapshot() snapshot {
	out := snapshot{Revision: revision(h.state), Token: h.token, Purposes: []purpose{}, Activity: slices.Clone(h.activity), ActivityRecorded: strconv.FormatUint(h.recorded, 10)}
	for _, p := range choices.Registry() {
		out.Purposes = append(out.Purposes, purpose{ID: p.ID, Name: p.Name, Notice: p.Notice, Data: p.Data, Recipient: p.Recipient,
			Retention: p.Retention, NoticeVersion: p.NoticeVersion, Allowed: h.state.Allowed(p.ID)})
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
		RecordedAt: at.Format(time.RFC3339), SourceEffect: webui.EffectNotObserved,
	})
	if len(h.activity) > maxActivity {
		h.activity = slices.Delete(h.activity, 0, len(h.activity)-maxActivity)
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	webui.SetHeaders(w)
	if !h.local(r) {
		http.Error(w, errRefused.message, errRefused.status)
		return
	}
	switch r.URL.Path {
	case sessionPath:
		if r.Method != http.MethodGet {
			webui.RefuseMethod(w, "GET")
			return
		}
		webui.WriteJSON(w, map[string]string{"mode": "preview"})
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
			webui.RefuseMethod(w, "GET, POST")
		}
	case impactPath:
		if r.Method != http.MethodPost {
			webui.RefuseMethod(w, "POST")
			return
		}
		post(h, w, r, h.explain)
	case withdrawAllPath:
		if r.Method != http.MethodPost {
			webui.RefuseMethod(w, "POST")
			return
		}
		post(h, w, r, h.withdrawAll)
	default:
		h.assets.ServeHTTP(w, r)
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

func respond(w http.ResponseWriter, value any, refused *refusal) {
	if refused != nil {
		http.Error(w, refused.message, refused.status)
		return
	}
	webui.WriteJSON(w, value)
}

// post authenticates the page (not a person), strictly decodes one bounded
// JSON object, then runs action. The session lock is held only inside action,
// so a slow reader cannot delay another decision such as a withdrawal.
func post[Request, Response any](h *Handler, w http.ResponseWriter, r *http.Request, action func(Request) (Response, *refusal)) {
	token := r.Header.Values(webui.TokenHeader)
	if len(r.Header.Values("Origin")) != 1 || len(token) != 1 || subtle.ConstantTimeCompare([]byte(token[0]), []byte(h.token)) != 1 {
		respond(w, nil, errRefused)
		return
	}
	var request Request
	if webui.ReadJSON(w, r, &request) != nil {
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
	return explanation{Report: report, Digest: digest}, nil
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
