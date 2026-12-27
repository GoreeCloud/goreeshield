//go:build linux

package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/relay"
	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

// realRelay is GoreeCloud Relay's own program with its own disposable database.
type realRelay struct {
	t       *testing.T
	dir, id string // private folder, container
	url     string
	roots   *x509.CertPool
	program string
	socket  string
}

func (r *realRelay) docker(stdin string, args ...string) string {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("docker %s: %v: %s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *realRelay) sql(login, query string) string {
	r.t.Helper()
	return r.docker(query, "exec", "-i", r.id, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", login, "-d", "postgres")
}

func (r *realRelay) put(name string, content []byte) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, name), content, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// newCertificate is for this computer only and ends within the hour.
func newCertificate(t *testing.T) (public, private []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	der2, err2 := x509.MarshalPKCS8PrivateKey(key)
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der2})
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// newRelay needs a checkout of GoreeCloud/relay, its built program and a pinned
// PostgreSQL image. The database has no network, only a socket in a new folder.
func newRelay(t *testing.T) *realRelay {
	t.Helper()
	source, program, image := os.Getenv("GOREESHIELD_RELAY_SOURCE"), os.Getenv("GOREESHIELD_RELAY_PROGRAM"), os.Getenv("GOREESHIELD_RELAY_POSTGRES")
	if source == "" || program == "" || !strings.HasPrefix(image, "postgres@sha256:") {
		t.Skip("set GOREESHIELD_RELAY_SOURCE, GOREESHIELD_RELAY_PROGRAM and GOREESHIELD_RELAY_POSTGRES to test with the real Relay")
	}
	r := &realRelay{t: t, dir: t.TempDir(), program: program}
	socket, err := os.MkdirTemp("", "goreeshield-relay-")
	if err == nil {
		err = os.Chmod(socket, 0o777)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(socket); err != nil {
			t.Error("socket folder not removed:", err)
		}
	})
	r.socket = socket
	name := make([]byte, 6)
	_, _ = rand.Read(name)
	r.id = r.docker("", "run", "-d", "--name", "goreeshield-relay-"+hex.EncodeToString(name), "--network", "none", "--memory", "256m", "--cpus", "1", "--pids-limit", "128",
		"-v", socket+":/var/run/postgresql", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", image, "-c", "listen_addresses=")
	t.Cleanup(func() {
		// The image takes ownership of the socket folder; hand it back first.
		_ = exec.Command("docker", "exec", "-u", "0", r.id, "chown", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "/var/run/postgresql").Run()
		r.docker("", "rm", "-f", "-v", r.id)
	})
	eventually(t, "the database", func() bool {
		return exec.Command("docker", "exec", r.id, "sh", "-c", `test "$(cat /proc/1/comm)" = postgres && psql -XqAt -U postgres -c 'SELECT 1'`).Run() == nil
	})
	r.sql("postgres", `CREATE ROLE relay_owner NOLOGIN; CREATE ROLE relay_publisher NOLOGIN; CREATE ROLE relay_worker NOLOGIN;
CREATE ROLE relay_maintenance NOLOGIN; CREATE ROLE relay_operator NOLOGIN; CREATE ROLE relay_consent NOLOGIN; GRANT CREATE ON DATABASE postgres TO relay_owner;`)
	for _, step := range []string{"001-foundation.sql", "002-consent-management.sql", "003-connection-notices.sql"} {
		schema, err := os.ReadFile(filepath.Join(source, "storage", "postgres", step))
		if err != nil {
			t.Fatal(err)
		}
		r.sql("postgres", "SET ROLE relay_owner;\n"+string(schema))
	}
	r.sql("postgres", `CREATE ROLE pub LOGIN; CREATE ROLE work LOGIN; CREATE ROLE boss LOGIN; CREATE ROLE people LOGIN;
GRANT relay_publisher TO pub; GRANT relay_worker TO work; GRANT relay_operator TO boss; GRANT relay_consent TO people;
INSERT INTO relay.source_policy VALUES ('home','urn:example:photos',300,100);
INSERT INTO relay.publisher_grant VALUES ('pub','urn:example:photos','home',true);
INSERT INTO relay.worker_grant VALUES ('work','home',true);
INSERT INTO relay.operator_grant(principal,tenant,enabled) VALUES ('boss','home',true);
INSERT INTO relay.consent_grant(principal,tenant,subject,enabled) VALUES ('people','home','*',true);`)
	return r
}

// start runs Relay's program for one Identity Space.
func (r *realRelay) start(issuer string, certificate *x509.Certificate, api *accesstoken.ClientKey) {
	t := r.t
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	public, private := newCertificate(t)
	r.put("tls.pem", public)
	r.put("tls.key", private)
	r.roots = x509.NewCertPool()
	r.roots.AppendCertsFromPEM(public)
	r.put("identity.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
	r.put("in.key", []byte("whsec_"+base64.StdEncoding.EncodeToString(key)))
	for _, login := range []string{"pub", "work", "people"} {
		r.put(login+".db", []byte("host="+r.socket+" user="+login+" dbname=postgres sslmode=disable"))
	}
	if err := api.Save(filepath.Join(r.dir, "api.pem")); err != nil {
		t.Fatal(err)
	}
	type object = map[string]any
	consents, health := freeAddress(t), freeAddress(t)
	config, err := json.Marshal(object{"listen": freeAddress(t), "health_listen": health, "tls": object{"cert_file": "tls.pem", "key_file": "tls.key"},
		"publishers": []object{{"name": "photos", "source": "urn:example:photos", "key_files": []string{"in.key"}, "database_url_file": "pub.db"}},
		"tenants":    []object{{"name": "home", "database_url_file": "work.db"}},
		"consent_api": object{"listen": consents, "tenant": "home", "database_url_file": "people.db",
			"identity": object{"issuer": issuer, "ca_file": "identity.pem", "key_file": "api.pem", "apps": []string{issuertest.WebApp}}}})
	if err != nil {
		t.Fatal(err)
	}
	r.put("relay.json", config)
	var log strings.Builder
	ctx, stop := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, r.program, "-config", filepath.Join(r.dir, "relay.json"))
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	})
	eventually(t, "Relay", func() bool {
		response, err := http.Get("http://" + health + "/readyz")
		if err != nil {
			return false
		}
		response.Body.Close()
		return response.StatusCode == http.StatusOK
	})
	r.url = "https://" + consents
}

const notice = `{"app":"Photos","place":"Living room frame","place_kind":"frame","what":"New photos in the Family album","when":"Each time a photo is added","kept":"The frame decides"}`

// offer arranges one connection for a person, as an operator does.
func (r *realRelay) offer(person string) {
	r.t.Helper()
	r.sql("boss", `SELECT * FROM relay.operator_create('home','urn:example:photos','frame','`+person+`',ARRAY['example.created'],'https://frame.home.example/in',1,'`+notice+`');`)
	r.sql("boss", "SELECT relay.operator_enable('home',(SELECT id FROM relay.operator_list('home',NULL,1)),true);")
}

func (r *realRelay) consent() string {
	r.t.Helper()
	return r.sql("postgres", "SELECT consent FROM relay.subscription;")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 150 {
		if ok() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal(what + " did not become ready")
}

// TestWithTheRealRelay checks that the client and the made-up Relay used by the
// other tests agree with the real one.
func TestWithTheRealRelay(t *testing.T) {
	f, r := setup(t), newRelay(t)
	api := issuertest.NewKey(t)
	f.issuer.Register(t, relay.Audience, api)
	r.start(f.issuer.Space("personal"), f.issuer.Certificate(), api)
	c := f.config()
	c.RelayURL, c.RelayCAs = r.url, r.roots
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	s.store.now = func() time.Time { return time.Now().Add(f.clock) }
	f.server = s

	r.offer(issuertest.People["alex"])
	alex, blair := f.signedIn("alex"), f.signedIn("blair")

	p := alex.connections("GET", "connections", "")
	if len(p.Connections) != 1 || len(p.Activity) != 2 || p.ActivityMore {
		t.Fatal(p)
	}
	first := p.Connections[0]
	if first.App != "Photos" || first.Place != "Living room frame" || first.PlaceKind != "frame" || first.What != "New photos in the Family album" || first.When != "Each time a photo is added" ||
		first.Kept != "The frame decides" || first.Destination != "frame.home.example" || !first.Described || first.Allowed || first.Paused || first.LastEvent != "requested" || first.KeptHours < 1 || p.Activity[1].Event != "requested" || p.Activity[0].Event != "resumed" {
		t.Fatal(first, p.Activity)
	}
	if p := blair.connections("GET", "connections", ""); len(p.Connections) != 0 || len(p.Activity) != 0 {
		t.Fatal("blair sees somebody else's", p)
	}
	blair.api(409, "POST", "connections", choose(first, true))
	if r.consent() != "f" {
		t.Fatal("blair allowed for alex")
	}
	p = alex.connections("POST", "connections", choose(first, true))
	if r.consent() != "t" || !p.Connections[0].Allowed || p.Activity[0].Event != "allowed" {
		t.Fatal(p)
	}

	// Paused, then described differently: consent ends and the old page cannot give it.
	id := p.Connections[0].ID
	r.sql("boss", "SELECT relay.operator_enable('home',"+id+",false);")
	if p = alex.connections("GET", "connections", ""); !p.Connections[0].Allowed || !p.Connections[0].Paused || p.Activity[0].Event != "paused" {
		t.Fatal(p)
	}
	shown := p.Connections[0]
	revision := r.sql("postgres", "SELECT revision FROM relay.subscription;")
	r.sql("boss", `SELECT * FROM relay.operator_update('home',`+id+`,`+revision+`,'`+issuertest.People["alex"]+`',ARRAY['example.created'],'https://frame.home.example/in',1,'`+strings.Replace(notice, "New photos", "All photos", 1)+`');`)
	alex.api(409, "POST", "connections", choose(shown, true))
	if p = alex.connections("GET", "connections", ""); r.consent() != "f" || p.Connections[0].Allowed || p.Connections[0].LastEvent != "changed" || p.Connections[0].What != "All photos in the Family album" {
		t.Fatal(p)
	}
	if p = alex.connections("POST", "connections", choose(p.Connections[0], true)); r.consent() != "t" {
		t.Fatal(p)
	}
	if p = alex.connections("POST", "connections", choose(shown, false)); r.consent() != "f" || p.Activity[0].Event != "withdrawn" {
		t.Fatal(p)
	}
	alex.connections("POST", "connections", choose(p.Connections[0], true))
	if p = alex.connections("POST", "connections/withdraw-all", `{}`); r.consent() != "f" || p.Connections[0].Allowed {
		t.Fatal(p)
	}

	// Relay itself asks Identity about each token.
	alex.connections("POST", "connections", choose(p.Connections[0], true))
	f.issuer.SetDown(true)
	alex.api(503, "POST", "connections/withdraw-all", `{}`)
	if r.consent() != "t" {
		t.Fatal("changed while Identity could not be asked")
	}
	f.issuer.SetDown(false)
	if p = alex.connections("POST", "connections/withdraw-all", `{}`); p.Connections[0].Allowed {
		t.Fatal(p)
	}
}
