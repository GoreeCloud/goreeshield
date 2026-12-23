//go:build linux && rehearsal

package web

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

// TestServiceRehearsal installs the service on a disposable machine and walks
// through an upgrade, two disasters and a rollback with made-up people. It
// changes the machine, so it refuses to run anywhere else.
func TestServiceRehearsal(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Geteuid() != 0 {
		t.Fatal("this test runs only as root on a disposable GitHub-hosted machine")
	}
	const (
		service  = "goreeshield-web.service"
		listen   = "127.0.0.1:18443"
		binary   = "/usr/local/bin/goreeshield-web"
		settings = "/etc/goreeshield"
		disk     = "/srv/goreeshield.img"
		data     = "/var/lib/goreeshield"
		live     = data + "/choices"
		backup   = "/var/backups/goreeshield"
	)
	previous, candidate, page, unit := os.Getenv("REHEARSAL_PREVIOUS"), os.Getenv("REHEARSAL_CANDIDATE"), os.Getenv("REHEARSAL_PAGE"), os.Getenv("REHEARSAL_UNIT")
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	done := func(what string) { t.Helper(); t.Log("DONE: " + what) }

	// --- install ---
	run("useradd", "--system", "--home-dir", data, "--no-create-home", "--shell", "/usr/sbin/nologin", "goreeshield")
	run("fallocate", "-l", "64M", disk)
	run("mkfs.ext4", "-q", "-I", "256", disk)
	run("mkdir", "-p", data)
	run("mount", "-o", "loop", disk, data)
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", service).Run()
		_ = exec.Command("umount", data).Run()
	})
	run("install", "-d", "-o", "goreeshield", "-g", "goreeshield", "-m", "0700", settings, backup)
	run("mkdir", "-p", "/usr/local/share/goreeshield")
	run("cp", "-r", page, "/usr/local/share/goreeshield/page")
	run("chmod", "-R", "a+rX", "/usr/local/share/goreeshield")
	run("install", "-m", "0755", previous, binary)
	run("install", "-m", "0644", unit, "/etc/systemd/system/"+service)
	run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
		"-addext", "subjectAltName=IP:127.0.0.1", "-keyout", settings+"/site.key", "-out", settings+"/site.crt")

	f := &fixture{t: t, issuer: issuertest.New(t)}
	// People reach the service through a proxy, as they would on a server.
	certificate, err := os.ReadFile(settings + "/site.crt")
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(certificate)
	inside := &url.URL{Scheme: "https", Host: listen}
	f.site = httptest.NewTLSServer(&httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.SetURL(inside); r.Out.Host = r.In.Host },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted}, DisableKeepAlives: true},
	})
	t.Cleanup(f.site.Close)
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(settings, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	issuerCA := write("issuer.crt", pemCertificate(f.issuer.Certificate()))
	save := func(name string, key *accesstoken.ClientKey) {
		t.Helper()
		if err := key.Save(filepath.Join(settings, name)); err != nil {
			t.Fatal(err)
		}
	}
	save("client.key", f.issuer.WebKey)
	save("api.key", f.issuer.APIKey)
	body, _ := json.Marshal(map[string]string{
		"public_url": f.site.URL, "listen": listen, "tls_certificate": settings + "/site.crt", "tls_key": settings + "/site.key",
		"issuer": f.issuer.Space("personal"), "issuer_ca": issuerCA, "client_id": issuertest.WebApp,
		"client_key_file": settings + "/client.key", "api_key_file": settings + "/api.key",
		"instance": "rehearsal", "data_directory": live, "assets": "/usr/local/share/goreeshield/page"})
	write("web.json", string(body))
	run("chown", "-R", "goreeshield:goreeshield", settings)
	run("systemctl", "daemon-reload")
	run("systemd-analyze", "verify", "/etc/systemd/system/"+service)
	run("systemctl", "enable", service)

	start := func() {
		t.Helper()
		run("systemctl", "start", service)
		for range 100 {
			if c, err := net.DialTimeout("tcp", listen, time.Second); err == nil {
				_ = c.Close()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("the service did not start\n" + run("journalctl", "-u", service, "-o", "cat", "-n", "20", "--no-pager"))
	}
	stop := func() {
		t.Helper()
		run("systemctl", "stop", service)
		if result := run("systemctl", "show", "-P", "Result", service); result != "success" {
			t.Fatal("the service did not stop cleanly:", result)
		}
	}
	start()
	pid := run("systemctl", "show", "-P", "MainPID", service)
	if user := run("ps", "-o", "user=", "-p", pid); !strings.HasPrefix(user, "goreesh") {
		t.Fatal("the service runs as", user)
	}
	t.Log(run("systemd-analyze", "security", "--no-pager", "--threshold=25", service))
	alex, blair := f.signedIn("alex"), f.signedIn("blair")
	alex.allow(metrics)
	alex.allow(remote)
	blair.allow(metrics)
	done("installed; two people made choices")

	// --- back up while it runs, then upgrade ---
	run("cp", "-a", live, backup+"/choices")
	stop()
	run("install", "-m", "0755", candidate, binary)
	start()
	alex.api(401, "GET", "choices", "") // a restart signs everybody out
	f.signedIn("alex").allowed(metrics, remote)
	done("backed up while running; upgraded; choices kept")

	// Replace both keys as the guide says: register old and new, move the
	// service over, then remove the old ones.
	app, api := issuertest.NewKey(t), issuertest.NewKey(t)
	save("client-next.key", app)
	save("api-next.key", api)
	run("chown", "goreeshield:goreeshield", settings+"/client-next.key", settings+"/api-next.key")
	f.issuer.Register(t, issuertest.WebApp, f.issuer.WebKey, app)
	f.issuer.Register(t, "shield-api", f.issuer.APIKey, api)
	run("mv", settings+"/client-next.key", settings+"/client.key")
	run("mv", settings+"/api-next.key", settings+"/api.key")
	run("systemctl", "restart", service)
	start()
	f.issuer.Register(t, issuertest.WebApp, app)
	f.issuer.Register(t, "shield-api", api)
	f.signedIn("alex").allowed(metrics, remote)
	done("both keys replaced; the old ones no longer work")

	// Copy the whole disk, then let Alex withdraw something.
	stop()
	run("umount", data)
	run("cp", disk, disk+".earlier")
	run("mount", "-o", "loop", disk, data)
	start()
	f.signedIn("alex").api(200, "POST", "choices", withdraw(metrics))

	everythingOff := func() {
		t.Helper()
		for _, person := range []string{"alex", "blair"} {
			b := f.signedIn(person)
			b.allowed()
			if len(b.allowed().Activity) == 0 {
				t.Fatal("restore lost the history of", person)
			}
		}
	}
	restore := func(from string) {
		t.Helper()
		out := run("runuser", "-u", "goreeshield", "--", binary, "--config", settings+"/web.json", "--restore", from)
		if !strings.Contains(out, "Restored choices for 2 people") {
			t.Fatal(out)
		}
	}

	// --- the choices folder is lost, and somebody copies the backup back ---
	stop()
	run("rm", "-rf", live)
	run("cp", "-a", backup+"/choices", live)
	run("systemctl", "start", service)
	time.Sleep(8 * time.Second) // longer than the restart delay
	state := run("systemctl", "show", "-p", "ActiveState,ExecMainStatus,NRestarts", service)
	for _, want := range []string{"ActiveState=failed", "ExecMainStatus=78", "NRestarts=0"} {
		if !strings.Contains(state, want) {
			t.Fatal("a folder that was put back was not refused once:", state)
		}
	}
	run("rm", "-rf", live)
	restore(backup + "/choices")
	run("systemctl", "reset-failed", service)
	start()
	everythingOff()
	f.signedIn("blair").allow(metrics)
	f.signedIn("blair").allowed(metrics)
	done("lost folder: hand-made copy refused without retrying; restore turned everything off; a new choice works")

	// --- the whole disk goes back to an earlier day ---
	stop()
	run("umount", data)
	run("cp", disk+".earlier", disk)
	run("mount", "-o", "loop", disk, data)
	start()
	// The documented limit: the service cannot tell, and Alex's withdrawal is
	// gone. If this ever fails, the guide can promise more.
	f.signedIn("alex").allowed(metrics, remote)
	stop()
	run("mv", live, data+"/before-restore")
	restore(data + "/before-restore")
	start()
	everythingOff()
	done("whole disk rolled back: not noticed, as documented; restore turned everything off")

	// --- go back to the previous version, then remove the service ---
	stop()
	run("install", "-m", "0755", previous, binary)
	start()
	everythingOff()
	log := run("journalctl", "-u", service, "-o", "cat", "--no-pager")
	for _, private := range []string{"PRIVATE", "client_assertion", "eyJ", "alex", issuertest.People["alex"]} {
		if strings.Contains(log, private) {
			t.Fatal("the system log holds something private")
		}
	}
	run("systemctl", "disable", "--now", service)
	run("rm", binary, "/etc/systemd/system/"+service)
	run("systemctl", "daemon-reload")
	if entries, err := os.ReadDir(live); err != nil || len(entries) < 3 {
		t.Fatal("removing the service removed choices", err)
	}
	done("previous version works with the same choices; the log is clean; removal keeps choices")
}

func pemCertificate(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}
