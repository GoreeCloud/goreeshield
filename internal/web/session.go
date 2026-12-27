package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/time/rate"
)

const (
	signInLifetime = 10 * time.Minute // long enough for a passkey or recovery
	idleLimit      = 15 * time.Minute
	sessionLimit   = 8 * time.Hour
	maxEntries     = 2048 // of each kind
)

func random() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // crypto/rand never returns an error
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// signIn is one browser's attempt to sign in. It is used once.
type signIn struct {
	csrf                   string
	state, nonce, verifier string // set when the person chooses to sign in
	fresh                  bool   // Identity must ask for credentials again
	started, expires       time.Time
}

// session is one signed-in browser. Tokens stay here and never reach the page.
type session struct {
	csrf          string
	subject       string
	account       string    // for the person to read; never used to decide anything
	began, active time.Time // guarded by store.mu
	limit         *rate.Limiter

	mu    sync.Mutex    // guards the tokens, and serializes refreshes
	token *oauth2.Token // for GoreeShield; also holds the refresh token
	relay *oauth2.Token // for GoreeCloud Relay only
}

// store keeps everything in memory, so a restart signs everybody out. Only a
// hash of each cookie is kept.
type store struct {
	mu       sync.Mutex
	now      func() time.Time
	signIns  map[[32]byte]*signIn
	sessions map[[32]byte]*session
}

func newStore(now func() time.Time) *store {
	return &store{now: now, signIns: map[[32]byte]*signIn{}, sessions: map[[32]byte]*session{}}
}

func key(cookie string) [32]byte { return sha256.Sum256([]byte(cookie)) }

func (s *session) expired(now time.Time) bool {
	return now.Sub(s.active) >= idleLimit || now.Sub(s.began) >= sessionLimit
}

// sweep requires s.mu.
func (s *store) sweep(now time.Time) {
	for k, v := range s.signIns {
		if !now.Before(v.expires) {
			delete(s.signIns, k)
		}
	}
	for k, v := range s.sessions {
		if v.expired(now) {
			delete(s.sessions, k)
		}
	}
}

// offer returns the browser's unused sign-in attempt, or starts a new one. When
// the store is full it refuses rather than ending somebody else's attempt.
func (s *store) offer(cookie string) (id, csrf string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if attempt := s.signIns[key(cookie)]; attempt != nil && attempt.state == "" && now.Before(attempt.expires) {
		return cookie, attempt.csrf, true
	}
	delete(s.signIns, key(cookie))
	s.sweep(now)
	if len(s.signIns) >= maxEntries {
		return "", "", false
	}
	id = random()
	attempt := &signIn{csrf: random(), expires: now.Add(signInLifetime)}
	s.signIns[key(id)] = attempt
	return id, attempt.csrf, true
}

// begin turns an offer into a request to Identity. It works once per offer.
func (s *store) begin(cookie, csrf string, fresh bool) (signIn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	attempt := s.signIns[key(cookie)]
	if attempt == nil || attempt.state != "" || !now.Before(attempt.expires) || !same(csrf, attempt.csrf) {
		return signIn{}, false
	}
	attempt.state, attempt.nonce, attempt.verifier = random(), random(), oauth2.GenerateVerifier()
	attempt.fresh, attempt.started = fresh, now
	return *attempt, true
}

// finish consumes an attempt whose state matches. A wrong state leaves the
// browser's real attempt usable.
func (s *store) finish(cookie, state string) (signIn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.signIns[key(cookie)]
	if attempt == nil || attempt.state == "" || !s.now().Before(attempt.expires) || !same(state, attempt.state) {
		return signIn{}, false
	}
	delete(s.signIns, key(cookie))
	return *attempt, true
}

func (s *store) open(subject, account string, token *oauth2.Token) (id string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.sweep(now)
	if len(s.sessions) >= maxEntries {
		return "", false
	}
	id = random()
	s.sessions[key(id)] = &session{csrf: random(), subject: subject, account: account, token: token, began: now, active: now, limit: rate.NewLimiter(5, 20)}
	return id, true
}

// find returns a live session and counts this as activity.
func (s *store) find(cookie string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	found, now := s.sessions[key(cookie)], s.now()
	if found == nil {
		return nil
	}
	if found.expired(now) {
		delete(s.sessions, key(cookie))
		return nil
	}
	found.active = now
	return found
}

func (s *store) close(cookie string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, key(cookie))
}
