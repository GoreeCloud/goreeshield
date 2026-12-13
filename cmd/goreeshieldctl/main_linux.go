//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/service"
)

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected status, notice, or check")
	}
	action := args[0]
	if action != "status" && action != "notice" && action != "check" {
		return errors.New("only status, notice and check are supported")
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	statePath := fs.String("state", "", "absolute path of local choice file")
	purpose := fs.String("purpose", "", "synthetic registered purpose")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if (action == "status") != (*purpose == "") {
		return errors.New("provide --purpose for notice/check, not status")
	}
	if *purpose != "" {
		if _, ok := choices.FindPurpose(*purpose); !ok {
			return errors.New("unknown processing purpose")
		}
	}
	path := *statePath
	if path == "" {
		var err error
		path, err = choices.DefaultPath()
		if err != nil {
			return err
		}
	}
	socket, err := (service.Server{Store: choices.Store{Path: path}}).SocketPath()
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return errors.New("local service unavailable")
	}
	defer conn.Close()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("local service peer unavailable")
	}
	if allowed, err := service.VerifyPeerUID(unix, uint32(os.Geteuid())); err != nil || !allowed {
		return errors.New("unauthorized local service peer")
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if err := json.NewEncoder(conn).Encode(service.Request{Action: action, Purpose: *purpose}); err != nil {
		return err
	}
	// Read a single bounded newline frame, never trusting partial JSON or
	// arbitrary peer-supplied errors. Validate everything before output.
	const maxResponseBytes = 64 * 1024
	line, err := bufio.NewReader(io.LimitReader(conn, maxResponseBytes+1)).ReadBytes('\n')
	if err != nil || len(line) > maxResponseBytes {
		return errors.New("invalid local service response")
	}
	return renderResponse(line, action, *purpose, out)
}

func renderResponse(line []byte, action, purpose string, out io.Writer) error {
	invalid := errors.New("invalid local service response")
	if err := choices.ValidateUniqueJSON(line); err != nil {
		return invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	// Pointer fields distinguish absent booleans from explicit denials.
	type status struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		Allowed       *bool  `json:"allowed"`
		NoticeVersion string `json:"notice_version"`
	}
	var response struct {
		OK       *bool            `json:"ok"`
		Error    string           `json:"error"`
		Statuses []status         `json:"statuses"`
		Purpose  *choices.Purpose `json:"purpose"`
		Allowed  *bool            `json:"allowed"`
	}
	if err := decoder.Decode(&response); err != nil || response.OK == nil {
		return invalid
	}
	if !*response.OK {
		return errors.New("local service rejected request")
	}
	if response.Error != "" {
		return invalid
	}
	switch action {
	case "check":
		if response.Allowed == nil || response.Purpose != nil || response.Statuses != nil {
			return invalid
		}
		fmt.Fprintf(out, "%s: %t (synthetic local decision only)\n", purpose, *response.Allowed)
	case "notice":
		expected, ok := choices.FindPurpose(purpose)
		if !ok || response.Purpose == nil || *response.Purpose != expected || response.Allowed != nil || response.Statuses != nil {
			return invalid
		}
		p := expected
		fmt.Fprintf(out, "%s (version %s)\n%s\nData: %s\nRecipient: %s\nRetention: %s\n", p.Name, p.NoticeVersion, p.Notice, p.Data, p.Recipient, p.Retention)
	case "status":
		registry := choices.Registry()
		if len(response.Statuses) != len(registry) || response.Allowed != nil || response.Purpose != nil {
			return invalid
		}
		seen := make(map[string]bool)
		for _, p := range response.Statuses {
			expected, ok := choices.FindPurpose(p.ID)
			if !ok || seen[p.ID] || p.Allowed == nil || p.Name != expected.Name || p.NoticeVersion != expected.NoticeVersion {
				return invalid
			}
			seen[p.ID] = true
		}
		for _, p := range response.Statuses {
			fmt.Fprintf(out, "%s: %t\n", p.ID, *p.Allowed)
		}
	default:
		return invalid
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "goreeshieldctl:", err)
		os.Exit(1)
	}
}
