// Package webui holds what every GoreeShield page server shares: the built page
// files, response headers and strict request bodies.
package webui

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

const (
	// TokenHeader carries the per-session value that other websites cannot read.
	TokenHeader = "X-GoreeShield-Token"

	maxAssets  = 8 * 1024 * 1024
	maxRequest = 4096
)

type asset struct {
	body []byte
	mime string
}

// Assets is an immutable set of page files.
type Assets map[string]asset

// NewAssets accepts an index and flat script, style and SVG files only.
func NewAssets(files map[string][]byte) (Assets, error) {
	assets, total := Assets{}, 0
	for name, data := range files {
		mime := ""
		flat := strings.HasPrefix(name, "/assets/") && strings.Count(name, "/") == 2
		switch {
		case name == "/":
			mime = "text/html; charset=utf-8"
		case flat && strings.HasSuffix(name, ".js"):
			mime = "text/javascript; charset=utf-8"
		case flat && strings.HasSuffix(name, ".css"):
			mime = "text/css; charset=utf-8"
		case flat && strings.HasSuffix(name, ".svg"):
			mime = "image/svg+xml"
		default:
			return nil, errors.New("unexpected page asset")
		}
		total += len(data)
		if total > maxAssets {
			return nil, errors.New("page assets exceed bound")
		}
		assets[name] = asset{bytes.Clone(data), mime}
	}
	if _, ok := assets["/"]; !ok {
		return nil, errors.New("missing page index")
	}
	return assets, nil
}

func (a Assets) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		RefuseMethod(w, "GET, HEAD")
		return
	}
	file, ok := a[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", file.mime)
	w.Header().Set("Content-Length", strconv.Itoa(len(file.body)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(file.body)
	}
}

// SetHeaders applies to every response, including refusals.
func SetHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func RefuseMethod(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func WriteJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// ReadJSON decodes one small object. Unknown, repeated and case-variant fields
// and trailing data are refused.
func ReadJSON(w http.ResponseWriter, r *http.Request, out any) error {
	invalid := errors.New("invalid request body")
	if r.Header.Get("Content-Type") != "application/json" {
		return invalid
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if err != nil || choices.ValidateUniqueJSON(raw) != nil {
		return invalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil {
		return invalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalid
	}
	return nil
}
