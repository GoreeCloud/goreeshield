//go:build linux

// Package personal lets a verified person see and change their own privacy
// choices. The registered purposes are still synthetic, so no real processing
// starts or stops here.
package personal

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/impact"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
)

// Fixed errors. None carries a name, token, path or stored value.
var (
	ErrDenied      = authz.ErrDenied
	ErrUnavailable = authz.ErrUnavailable
	ErrInvalid     = errors.New("invalid privacy choice")
	ErrChanged     = errors.New("choice changed; review it again")
	ErrStorage     = errors.New("privacy choices are unavailable")
)

// Service holds no person. Each call establishes who is asking.
type Service struct {
	instance             string
	read, write, consent authz.Guard
	withdrawals          authz.Guard
	services, deleters   map[string][]string
	directory            scoped.Directory
	now                  func() time.Time
}

func New(connection *identity.Connection, directory scoped.Directory) (*Service, error) {
	read, err := connection.Guard(identity.ReadScope)
	if err != nil {
		return nil, err
	}
	write, err := connection.Guard(identity.WriteScope)
	if err != nil {
		return nil, err
	}
	consent, err := connection.Guard(identity.ConsentScope)
	if err != nil {
		return nil, err
	}
	withdrawals, err := connection.Guard(identity.WithdrawalsScope)
	if err != nil {
		return nil, err
	}
	for _, listed := range []map[string][]string{connection.Services(), connection.Deleters()} {
		for _, purposes := range listed {
			for _, id := range purposes {
				if _, ok := choices.FindPurpose(id); !ok {
					return nil, identity.ErrConfiguration
				}
			}
		}
	}
	// Fail at startup, not on somebody's first request.
	if _, err := directory.StoreInstance(connection.Instance(), "startup-check", "startup-check"); errors.Is(err, scoped.ErrInvalidScope) {
		return nil, identity.ErrConfiguration
	} else if err != nil {
		return nil, ErrStorage
	}
	if err := directory.Claim(); errors.Is(err, scoped.ErrPutBack) {
		return nil, err
	} else if err != nil {
		return nil, ErrStorage
	}
	return &Service{instance: connection.Instance(), read: read, write: write, consent: consent, withdrawals: withdrawals,
		services: connection.Services(), deleters: connection.Deleters(), directory: directory, now: time.Now}, nil
}

// View is one person's current choices.
type View struct {
	Revision  uint64     `json:"revision"`
	Allowed   []string   `json:"allowed"`
	Decisions []Decision `json:"decisions"`
}

// Decision is the latest choice for one purpose. Earlier ones are not kept.
type Decision struct {
	Purpose  string    `json:"purpose"`
	Granted  bool      `json:"granted"`
	Revision uint64    `json:"revision"`
	At       time.Time `json:"at"`
}

func view(s choices.State) View {
	v := View{Revision: s.Revision, Allowed: []string{}, Decisions: []Decision{}}
	for _, p := range choices.Registry() {
		if s.Allowed(p.ID) {
			v.Allowed = append(v.Allowed, p.ID)
		}
		if c, ok := s.Choices[p.ID]; ok {
			v.Decisions = append(v.Decisions, Decision{p.ID, c.Granted, c.Revision, c.ChangedAt})
		}
	}
	return v
}

// own verifies the caller, then opens that person's store and no other.
func (s *Service) own(ctx context.Context, guard authz.Guard, scope, token string) (choices.Store, error) {
	who, err := guard.Identify(ctx, token, s.instance, scope)
	if err != nil {
		return choices.Store{}, err
	}
	return s.open(who)
}

func (s *Service) open(who authz.Claims) (choices.Store, error) {
	store, err := s.directory.StoreInstance(s.instance, who.Tenant, who.Subject)
	if errors.Is(err, scoped.ErrInvalidScope) {
		return choices.Store{}, ErrDenied
	}
	if err != nil {
		return choices.Store{}, ErrStorage
	}
	return store, nil
}

func (s *Service) View(ctx context.Context, token string) (View, error) {
	store, err := s.own(ctx, s.read, identity.ReadScope, token)
	if err != nil {
		return View{}, err
	}
	state, err := store.Read()
	if err != nil {
		return View{}, ErrStorage
	}
	return view(state), nil
}

// Consented tells a service whether the person it is serving allows one purpose
// right now. The service learns nothing about other purposes, and an unknown
// purpose looks the same as one that belongs to another service.
func (s *Service) Consented(ctx context.Context, token, purpose string) (bool, error) {
	who, err := s.consent.Identify(ctx, token, s.instance, identity.ConsentScope)
	if err != nil {
		return false, err
	}
	if !slices.Contains(s.services[who.Service], purpose) {
		return false, ErrInvalid
	}
	store, err := s.open(who)
	if err != nil {
		return false, err
	}
	state, err := store.Read()
	if err != nil {
		return false, ErrStorage
	}
	return state.Allowed(purpose), nil
}

// WithdrawnSince tells a listed program since when a person has turned off one
// purpose, so that it can delete what it still holds. False means that there is
// no such date: never asked, allowed, turned off by a restore, or no such
// person. The program cannot tell these apart.
func (s *Service) WithdrawnSince(ctx context.Context, token, purpose, person string) (time.Time, bool, error) {
	program, err := s.withdrawals.Identify(ctx, token, s.instance, identity.WithdrawalsScope)
	if err != nil {
		return time.Time{}, false, err
	}
	if !slices.Contains(s.deleters[program.Service], purpose) {
		return time.Time{}, false, ErrInvalid
	}
	store, err := s.open(authz.Claims{Tenant: program.Tenant, Subject: person})
	if errors.Is(err, ErrDenied) {
		return time.Time{}, false, ErrInvalid
	}
	if err != nil {
		return time.Time{}, false, err
	}
	state, err := store.Read()
	if err != nil {
		return time.Time{}, false, ErrStorage
	}
	at, ok := state.WithdrawnSince(purpose)
	if !ok || at.After(s.now()) {
		// A clock that was once wrong can leave a date in the future.
		return time.Time{}, false, nil
	}
	return at, true, nil
}

// Explain describes a proposed change and returns the digest that Allow needs.
// It records nothing, so the read permission is enough.
func (s *Service) Explain(ctx context.Context, token, purpose string, grant bool) (impact.Report, string, error) {
	store, err := s.own(ctx, s.read, identity.ReadScope, token)
	if err != nil {
		return impact.Report{}, "", err
	}
	if _, ok := choices.FindPurpose(purpose); !ok {
		return impact.Report{}, "", ErrInvalid
	}
	state, err := store.Read()
	if err != nil {
		return impact.Report{}, "", ErrStorage
	}
	report, err := impact.Evaluate(state, purpose, grant, s.now().UTC())
	if err != nil {
		return impact.Report{}, "", ErrInvalid
	}
	digest, err := report.Digest()
	if err != nil {
		return impact.Report{}, "", ErrInvalid
	}
	return report, digest, nil
}

// Allow records a grant only if reviewed still describes the exact change. The
// digest covers the current revision and notice, so neither is asked for again.
func (s *Service) Allow(ctx context.Context, token, purpose, reviewed string) (View, error) {
	store, err := s.own(ctx, s.write, identity.WriteScope, token)
	if err != nil {
		return View{}, err
	}
	p, ok := choices.FindPurpose(purpose)
	if !ok || reviewed == "" {
		return View{}, ErrInvalid
	}
	return s.update(ctx, store, func(state *choices.State, now time.Time) error {
		report, err := impact.Evaluate(*state, p.ID, true, now)
		if err != nil {
			return ErrInvalid
		}
		if !report.Matches(reviewed) {
			return ErrChanged
		}
		if state.Grant(p.ID, p.NoticeVersion, true, now) != nil {
			return ErrInvalid
		}
		return nil
	})
}

// Withdraw turns off the named purposes, or every one if none is named. What only
// a restore turned off, or a changed notice, becomes the person's own decision.
// It needs no review or revision: nothing may stand in the way of a withdrawal.
func (s *Service) Withdraw(ctx context.Context, token string, purposes ...string) (View, error) {
	store, err := s.own(ctx, s.write, identity.WriteScope, token)
	if err != nil {
		return View{}, err
	}
	for _, id := range purposes {
		if _, ok := choices.FindPurpose(id); !ok {
			return View{}, ErrInvalid
		}
	}
	return s.update(ctx, store, func(state *choices.State, now time.Time) error {
		for _, p := range choices.Registry() {
			if state.Unsettled(p.ID) && (len(purposes) == 0 || slices.Contains(purposes, p.ID)) {
				if state.Withdraw(p.ID, now) != nil {
					return ErrInvalid
				}
			}
		}
		return nil
	})
}

// update applies one change under the person's own file lock. A failed change
// writes nothing. Only this package's fixed errors leave it.
func (s *Service) update(ctx context.Context, store choices.Store, change func(*choices.State, time.Time) error) (View, error) {
	var result View
	err := store.Update(func(state *choices.State) error {
		// Waiting for the lock can outlast the caller.
		if ctx.Err() != nil {
			return ErrDenied
		}
		if err := change(state, s.now().UTC()); err != nil {
			return err
		}
		result = view(*state)
		return nil
	})
	switch {
	case err == nil:
		return result, nil
	case errors.Is(err, ErrDenied), errors.Is(err, ErrInvalid), errors.Is(err, ErrChanged):
		return View{}, err
	}
	return View{}, ErrStorage
}
