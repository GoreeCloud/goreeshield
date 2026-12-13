//go:build linux

package testfixture

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

// ReadHeadRequest is for synthetic source subprocesses only. Consume one
// bounded, EOF-delimited message before responding so close cannot discard
// unread request bytes. Never interpret partial or ambiguous JSON.
func ReadHeadRequest(conn net.Conn, target any) error {
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	const max = 4096
	payload, err := io.ReadAll(io.LimitReader(conn, max+1))
	if err != nil || len(payload) > max {
		return errors.New("invalid fixture request")
	}
	if err := choices.ValidateUniqueJSON(payload); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	return dec.Decode(target)
}
