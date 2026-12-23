//go:build linux

// Command goreeshield-identity-check is a disposable test service for
// GoreeCloud Identity's engine fixture. It accepts only that fixture's loopback
// issuer and keeps choices in a folder the fixture deletes. Never deploy it.
//
// Input is one JSON object per line: first the configuration, then one call per
// line. Replies never contain a token, credential, person or path.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/personal"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

var fixtureIssuer = regexp.MustCompile(`^https://127\.0\.0\.1:18765/realms/identity-shield-[a-z]+-ci$`)

type config struct {
	Issuer, Key, CAFile, Instance, Directory string // Key is the path of a key file
	Clients                                  []string
	Services                                 map[string][]string
}

type call struct {
	Do, Token, Purpose, Reviewed string
}

type reply struct {
	OK       bool           `json:"ok"`
	Allowed  *bool          `json:"allowed,omitempty"`
	View     *personal.View `json:"view,omitempty"`
	Reviewed string         `json:"reviewed,omitempty"`
	Refused  string         `json:"refused,omitempty"`
}

func answer(s *personal.Service, c call) (reply, error) {
	var view personal.View
	var allowed bool
	var digest string
	var err error
	ctx := context.Background()
	switch c.Do {
	case "view":
		view, err = s.View(ctx, c.Token)
	case "explain":
		_, digest, err = s.Explain(ctx, c.Token, c.Purpose, true)
	case "allow":
		view, err = s.Allow(ctx, c.Token, c.Purpose, c.Reviewed)
	case "withdraw":
		view, err = s.Withdraw(ctx, c.Token, c.Purpose)
	case "withdraw-all":
		view, err = s.Withdraw(ctx, c.Token)
	case "consented":
		allowed, err = s.Consented(ctx, c.Token, c.Purpose)
	default:
		return reply{}, errors.New("unknown call")
	}
	for name, known := range map[string]error{"denied": personal.ErrDenied, "unavailable": personal.ErrUnavailable,
		"invalid": personal.ErrInvalid, "changed": personal.ErrChanged} {
		if errors.Is(err, known) {
			return reply{Refused: name}, nil
		}
	}
	if err != nil {
		return reply{}, err
	}
	if c.Do == "explain" {
		return reply{OK: true, Reviewed: digest}, nil
	}
	if c.Do == "consented" {
		return reply{OK: true, Allowed: &allowed}, nil
	}
	return reply{OK: true, View: &view}, nil
}

func run(in io.Reader, out io.Writer, issuers *regexp.Regexp) error {
	input, output := json.NewDecoder(bufio.NewReader(in)), json.NewEncoder(out)
	var c config
	if err := input.Decode(&c); err != nil || !issuers.MatchString(c.Issuer) {
		return errors.New("only the disposable fixture issuer is accepted")
	}
	pem, err := os.ReadFile(c.CAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("fixture certificate unavailable")
	}
	key, err := accesstoken.LoadClientKey(c.Key)
	if err != nil {
		return err
	}
	connection, err := identity.Connect(context.Background(), identity.Config{Issuer: c.Issuer, Key: key, Clients: c.Clients, Instance: c.Instance, RootCAs: roots, Services: c.Services})
	if err != nil {
		return err
	}
	service, err := personal.New(connection, scoped.Directory{Root: c.Directory})
	if err != nil {
		return err
	}
	if err := output.Encode(map[string]bool{"ready": true}); err != nil {
		return err
	}
	for {
		var next call
		if err := input.Decode(&next); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return errors.New("invalid call")
		}
		result, err := answer(service, next)
		if err != nil {
			return err
		}
		if err := output.Encode(result); err != nil {
			return err
		}
	}
}

func main() {
	if err := run(os.Stdin, os.Stdout, fixtureIssuer); err != nil {
		os.Stderr.WriteString("goreeshield-identity-check: " + err.Error() + "\n")
		os.Exit(1)
	}
}
