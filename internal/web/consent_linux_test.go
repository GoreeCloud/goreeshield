//go:build linux

package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
)

const appSync = "demo-app-sync"

func TestServiceAsksAboutOnePurpose(t *testing.T) {
	f := setup(t)
	token := f.issuer.Token(t, "personal", issuertest.People["alex"], "", issuertest.Claims{
		"client_id": "opensync-api", "azp": "opensync-api", "scope": identity.ConsentScope})
	question := `{"purpose":"` + appSync + `"}`
	ask := func(want int, method, body string, headers map[string]string) string {
		t.Helper()
		all := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json", "Origin": "", "X-Goreeshield-Token": ""}
		for k, v := range headers {
			all[k] = v
		}
		response, text := f.browser().send(method, f.site.URL+ConsentPath, body, all)
		if response.StatusCode != want {
			t.Fatalf("status %d, want %d: %s", response.StatusCode, want, text)
		}
		if want == http.StatusOK && response.Header.Get("Cache-Control") != "no-store" {
			t.Error("the answer can be stored")
		}
		if strings.Contains(text, token) || strings.Contains(text, "private-name") {
			t.Error("the answer repeats what was sent")
		}
		return strings.TrimSpace(text)
	}
	// Until the owner lists a service this is a page that does not exist, which
	// cannot be posted to, and nobody looks at the token.
	before := f.issuer.CheckCount()
	ask(http.StatusMethodNotAllowed, "POST", question, nil)
	ask(http.StatusNotFound, "GET", "", nil)
	if f.issuer.CheckCount() != before {
		t.Error("an unlisted service was answered")
	}
	c := f.config()
	c.Services = map[string][]string{"opensync-api": {appSync}}
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	f.server = s

	if got := ask(200, "POST", question, nil); got != `{"allowed":false}` {
		t.Fatal(got)
	}
	alex := f.signedIn("alex")
	alex.allow(appSync)
	if got := ask(200, "POST", question, nil); got != `{"allowed":true}` {
		t.Fatal(got)
	}
	alex.api(200, "POST", "choices", withdraw(appSync))
	if got := ask(200, "POST", question, nil); got != `{"allowed":false}` {
		t.Fatal(got)
	}

	ask(405, "GET", "", nil)
	for _, wrong := range []map[string]string{{"Authorization": ""}, {"Authorization": token}, {"Authorization": "Bearer "}, {"Authorization": "Bearer x"}} {
		ask(401, "POST", question, wrong)
	}
	// A browser never asks, whoever it belongs to.
	for _, browser := range []map[string]string{{"Origin": f.site.URL}, {"Cookie": "a=b"}, {"Sec-Fetch-Site": "same-origin"}} {
		ask(403, "POST", question, browser)
	}
	for _, body := range []string{"", "[]", `{"purpose":1}`, `{"purpose":"x","person":"blair"}`, question + question, `{"purpose":"a","purpose":"b"}`} {
		ask(400, "POST", body, nil)
	}
	ask(400, "POST", question, map[string]string{"Content-Type": "text/plain"})
	ask(403, "POST", `{"purpose":"private-name"}`, nil)
	ask(403, "POST", `{"purpose":"`+metrics+`"}`, nil)
	f.issuer.SetDown(true)
	ask(503, "POST", question, nil)
	f.issuer.SetDown(false)
	f.issuer.Revoke(t, token)
	ask(401, "POST", question, nil)
}

func TestAProgramAsksSinceWhenAPurposeIsOff(t *testing.T) {
	f := setup(t)
	token := f.issuer.Token(t, "personal", "service-account-0001", "", issuertest.Claims{"client_id": "opensync-cleanup",
		"azp": "opensync-cleanup", "scope": identity.WithdrawalsScope, "auth_time": nil})
	person := issuertest.People["alex"]
	question := `{"purpose":"` + appSync + `","person":"` + person + `"}`
	ask := func(want int, method, body string, headers map[string]string) string {
		t.Helper()
		all := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json", "Origin": "", "X-Goreeshield-Token": ""}
		for k, v := range headers {
			all[k] = v
		}
		response, text := f.browser().send(method, f.site.URL+WithdrawalPath, body, all)
		if response.StatusCode != want {
			t.Fatalf("status %d, want %d: %s", response.StatusCode, want, text)
		}
		if strings.Contains(text, token) || strings.Contains(text, person) || strings.Contains(text, "private-name") {
			t.Error("the answer repeats what was sent")
		}
		return strings.TrimSpace(text)
	}
	c := f.config()
	c.Services = map[string][]string{"opensync-api": {appSync}}
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	f.server = s
	// Listing a service that forwards does not open this address.
	before := f.issuer.CheckCount()
	ask(http.StatusMethodNotAllowed, "POST", question, nil)
	if f.issuer.CheckCount() != before {
		t.Error("an unlisted program was answered")
	}
	c.Deleters = map[string][]string{"opensync-cleanup": {appSync}}
	if f.server, err = New(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	const none = `{"withdrawn_at":null}`
	if got := ask(200, "POST", question, nil); got != none {
		t.Fatal(got)
	}
	alex := f.signedIn("alex")
	alex.allow(appSync)
	if got := ask(200, "POST", question, nil); got != none {
		t.Fatal(got)
	}
	from := time.Now().Unix()
	alex.api(200, "POST", "choices", withdraw(appSync))
	var got struct {
		At *int64 `json:"withdrawn_at"`
	}
	if text := ask(200, "POST", question, nil); json.Unmarshal([]byte(text), &got) != nil || got.At == nil || *got.At < from || *got.At > time.Now().Unix() {
		t.Fatal(text)
	}
	ask(405, "GET", "", nil)
	for _, wrong := range []map[string]string{{"Authorization": ""}, {"Authorization": token}, {"Authorization": "Bearer x"}} {
		ask(401, "POST", question, wrong)
	}
	for _, browser := range []map[string]string{{"Origin": f.site.URL}, {"Cookie": "a=b"}, {"Sec-Fetch-Site": "same-origin"}} {
		ask(403, "POST", question, browser)
	}
	for _, body := range []string{"", "[]", `{"purpose":1}`, `{"purpose":"a","person":"b","more":1}`, question + question, `{"person":"a","person":"b"}`} {
		ask(400, "POST", body, nil)
	}
	for _, body := range []string{`{"purpose":"private-name","person":"` + person + `"}`, `{"purpose":"` + metrics + `","person":"` + person + `"}`, `{"purpose":"` + appSync + `"}`} {
		ask(403, "POST", body, nil)
	}
	f.issuer.SetDown(true)
	ask(503, "POST", question, nil)
	f.issuer.SetDown(false)
	f.issuer.Revoke(t, token)
	ask(401, "POST", question, nil)
}
