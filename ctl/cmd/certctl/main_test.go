package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1password/onepassword-sdk-go"
	"github.com/advt3/inkan/core/store"
	"github.com/advt3/inkan/internal/opfake"
	"go.step.sm/crypto/pemutil"
)

func seedIssuer(t *testing.T, fake *opfake.Client, ref string, b *store.IssuerBundle) {
	t.Helper()
	if err := fake.Router().PutIssuer(context.Background(), ref, *b); err != nil {
		t.Fatal(err)
	}
}

func issuerPassword(t *testing.T, fake *opfake.Client, ref string) string {
	t.Helper()
	b, err := fake.Router().GetIssuer(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return string(b.Password)
}

func getLeaf(t *testing.T, fake *opfake.Client, ref string) *store.LeafBundle {
	t.Helper()
	b, err := fake.Router().GetLeaf(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func makeFakeIssuer(t *testing.T) *store.IssuerBundle {
	t.Helper()
	return makeFakeIssuerEKU(t, x509.ExtKeyUsageClientAuth)
}

func makeFakeIssuerEKU(t *testing.T, eku x509.ExtKeyUsage) *store.IssuerBundle {
	t.Helper()
	now := time.Now().UTC().Add(-time.Hour)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             now,
		NotAfter:              now.Add(20 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "mqtt-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...,
	)
	pass := []byte("pw")
	blk, err := pemutil.Serialize(interKey, pemutil.WithPassword(pass))
	if err != nil {
		t.Fatal(err)
	}
	return &store.IssuerBundle{ChainPEM: chainPEM, KeyPEM: pem.EncodeToMemory(blk), Password: pass}
}

func TestCertctlIssueAndExitCodes(t *testing.T) {
	fake := opfake.New()
	seedIssuer(t, fake, "op://infra/mqtt", makeFakeIssuer(t))
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return fake.Router() },
		lookup:   func(string) (string, bool) { return "", false },
		stdout:   &outBuf,
		stderr:   &errBuf,
	}

	okDir := t.TempDir()
	code := run([]string{
		"client", "issue",
		"--issuer", "op://infra/mqtt",
		"--cn", "dev-42",
		"--out", okDir,
	}, deps)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	for _, f := range []string{"dev-42.crt", "dev-42.key", "root.crt"} {
		if _, err := os.Stat(filepath.Join(okDir, f)); err != nil {
			t.Fatalf("expected %s to exist: %v", f, err)
		}
	}

	badDir := t.TempDir()
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"client", "issue",
		"--issuer", "op://infra/mqtt",
		"--out", badDir,
	}, deps)
	if code == 0 {
		t.Fatal("expected non-zero exit for missing --cn")
	}
	code = run([]string{
		"client", "issue",
		"--issuer", "op://infra/mqtt",
		"--cn", "dev-43",
		"--out", badDir,
		"--days", "0",
	}, deps)
	if code == 0 {
		t.Fatal("expected non-zero exit for --days 0")
	}
	entries, err := os.ReadDir(badDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no files written on error, got %d", len(entries))
	}
}

func TestCertctlCACommands(t *testing.T) {
	fake := opfake.New()
	var outBuf, errBuf bytes.Buffer
	var ranCmd string
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return fake.Router() },
		lookup:   func(string) (string, bool) { return "", false },
		runner: func(_ context.Context, name string, _ ...string) error {
			ranCmd = name
			return nil
		},
		stdout: &outBuf,
		stderr: &errBuf,
	}

	// 1. ca init
	code := run([]string{"ca", "init", "--cn", "example-root", "--out", "op://infra/root"}, deps)
	if code != 0 {
		t.Fatalf("ca init exit %d: %s", code, errBuf.String())
	}
	assertCAOutput(t, outBuf.String(), "op://infra/root", issuerPassword(t, fake, "op://infra/root"))

	// 2. ca issue-intermediate
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"ca", "issue-intermediate",
		"--issuer", "op://infra/root",
		"--cn", "example-tls",
		"--eku", "serverAuth",
		"--eku", "clientAuth",
		"--out", "op://infra/tls-v1",
	}, deps)
	if code != 0 {
		t.Fatalf("ca issue-intermediate exit %d: %s", code, errBuf.String())
	}
	assertCAOutput(t, outBuf.String(), "op://infra/tls-v1", issuerPassword(t, fake, "op://infra/tls-v1"))

	// 3. ca rotate-intermediate
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"ca", "rotate-intermediate",
		"--issuer", "op://infra/root",
		"--from", "op://infra/tls-v1",
		"--out", "op://infra/tls-v2",
	}, deps)
	if code != 0 {
		t.Fatalf("ca rotate-intermediate exit %d: %s", code, errBuf.String())
	}
	assertCAOutput(t, outBuf.String(), "op://infra/tls-v2", issuerPassword(t, fake, "op://infra/tls-v2"))

	// 4. ca install
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{"ca", "install", "--ref", "op://infra/root", "--trust-dir", t.TempDir()}, deps)
	if code != 0 {
		t.Fatalf("ca install exit %d: %s", code, errBuf.String())
	}
	if ranCmd == "" {
		t.Fatal("expected ca install to invoke runner")
	}

	// 5. Invalid flags must exit 2.
	for _, badArgs := range [][]string{
		{"ca", "init", "--cn", "r", "--out", "op://infra/r2", "--days", "0"},
		{"ca", "issue-intermediate", "--issuer", "op://infra/root", "--cn", "i", "--eku", "bogus", "--out", "op://infra/i2"},
		{"ca", "rotate-intermediate", "--issuer", "op://infra/root", "--from", "op://infra/tls-v1", "--out", "op://infra/i3", "--days", "-5"},
	} {
		if code := run(badArgs, deps); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d", badArgs, code)
		}
	}
}

func assertCAOutput(t *testing.T, out, ref, password string) {
	t.Helper()
	for _, want := range []string{"serial=", "ref=" + ref, "not_after="} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected output %q to contain %q", out, want)
		}
	}
	if password != "" && strings.Contains(out, password) {
		t.Fatal("output leaked CA password")
	}
}

func TestCertctlSecretGenerate(t *testing.T) {
	fake := opfake.New()
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return fake.Router() },
		lookup:   func(string) (string, bool) { return "", false },
		stdout:   &outBuf,
		stderr:   &errBuf,
	}

	// 1. Valid call creates item and prints ref= and fields= without any secret value.
	code := run([]string{
		"secret", "generate",
		"--out", "op://v/example-update-server",
		"--category", "login",
		"--set", "username=hawkbitadmin",
		"--field", "password=hex:16",
		"--field", "db_password=hex:24",
	}, deps)
	if code != 0 {
		t.Fatalf("secret generate exit %d: %s", code, errBuf.String())
	}
	out := outBuf.String()
	if !strings.Contains(out, "ref=op://v/example-update-server") || !strings.Contains(out, "fields=username,password,db_password") {
		t.Fatalf("unexpected stdout: %q", out)
	}
	for _, f := range fake.Item("v", "example-update-server").Fields {
		if f.FieldType == onepassword.ItemFieldTypeConcealed && strings.Contains(out, f.Value) {
			t.Fatalf("stdout leaked generated secret value for %s", f.ID)
		}
	}

	// 2. --if-missing on existing item exits 0 and prints status=exists.
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"secret", "generate",
		"--out", "op://v/example-update-server",
		"--field", "password=hex:16",
		"--if-missing",
	}, deps)
	if code != 0 {
		t.Fatalf("secret generate --if-missing exit %d: %s", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "status=exists") {
		t.Fatalf("expected status=exists in stdout, got %q", outBuf.String())
	}

	// 3. Duplicate item without --if-missing exits 1.
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"secret", "generate",
		"--out", "op://v/example-update-server",
		"--field", "password=hex:16",
	}, deps)
	if code != 1 {
		t.Fatalf("expected exit 1 for duplicate item, got %d", code)
	}

	// 4. Invalid spec exits 2 before store access.
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"secret", "generate",
		"--out", "op://v/other",
		"--field", "password=hex:8",
	}, deps)
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid spec, got %d", code)
	}
}

func TestCertctlCodesignIssue(t *testing.T) {
	fake := opfake.New()
	seedIssuer(t, fake, "op://infra/rauc", makeFakeIssuerEKU(t, x509.ExtKeyUsageCodeSigning))
	var outBuf, errBuf bytes.Buffer
	storeCalls := 0
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { storeCalls++; return fake.Router() },
		lookup:   func(string) (string, bool) { return "", false },
		stdout:   &outBuf,
		stderr:   &errBuf,
	}
	args := []string{
		"codesign", "issue",
		"--issuer", "op://infra/rauc",
		"--cn", "example-codesign",
		"--out", "op://v/example-codesign",
	}

	if code := run(args, deps); code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	out := outBuf.String()
	if !strings.HasPrefix(out, "serial=") || !strings.Contains(out, " not_after=") || strings.Count(out, "\n") != 1 {
		t.Fatalf("unexpected stdout: %q", out)
	}
	bundle := getLeaf(t, fake, "op://v/example-codesign")
	if strings.Contains(out+errBuf.String(), "PRIVATE KEY") || strings.Contains(out, string(bundle.KeyPEM)) {
		t.Fatal("key material leaked to output")
	}

	// Existing output item exits 1.
	outBuf.Reset()
	errBuf.Reset()
	if code := run(args, deps); code != 1 {
		t.Fatalf("expected exit 1 for existing item, got %d", code)
	}

	// Usage errors exit 2 before any store call.
	storeCalls, fake.Calls = 0, 0
	bad := [][]string{
		append(append([]string{}, args...), "--days", "0"),
		{"codesign", "issue", "--issuer", "op://infra/rauc", "--out", "op://v/x"},
		{"codesign", "issue", "--issuer", "op://infra/rauc", "--cn", "", "--out", "op://v/x"},
		{"codesign", "issue", "--issuer", "op://infra/rauc", "--cn", "x"},
		{"codesign", "issue", "--cn", "x", "--out", "op://v/x"},
		{"codesign", "issue", "--issuer", "op://infra/rauc", "--cn", "x", "--out", t.TempDir()},
	}
	for _, a := range bad {
		if code := run(a, deps); code != 2 {
			t.Fatalf("%v: expected exit 2, got %d", a, code)
		}
	}
	if storeCalls != 0 || fake.Calls != 0 {
		t.Fatalf("store used on usage error: newStore=%d calls=%d", storeCalls, fake.Calls)
	}
}

func TestCertctlIssueForceIntoOpRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		eku  x509.ExtKeyUsage
		args []string
	}{
		{"server", x509.ExtKeyUsageServerAuth, []string{"server", "issue", "--san", "api.example.com"}},
		{"client", x509.ExtKeyUsageClientAuth, []string{"client", "issue"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := opfake.New()
			seedIssuer(t, fake, "op://infra/ca", makeFakeIssuerEKU(t, tc.eku))
			var errBuf bytes.Buffer
			deps := runtimeDeps{
				newStore: func(store.LookupEnv) store.Store { return fake.Router() },
				stdout:   &bytes.Buffer{},
				stderr:   &errBuf,
			}
			args := append(tc.args, "--issuer", "op://infra/ca", "--cn", "api.example.com", "--out", "op://apps/api-tls", "--force")

			code := run(args, deps)

			if code != 1 || !strings.Contains(errBuf.String(), "--force") {
				t.Fatalf("expected exit 1 naming --force, got %d (stderr=%s)", code, errBuf.String())
			}
			if fake.Len() != 1 {
				t.Fatalf("expected only the issuer item, got %d items", fake.Len())
			}
		})
	}
}

func TestCertctlIssueNeverChangesExistingItem(t *testing.T) {
	fake := opfake.New()
	seedIssuer(t, fake, "op://infra/tls", makeFakeIssuerEKU(t, x509.ExtKeyUsageServerAuth))
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return fake.Router() },
		stdout:   &bytes.Buffer{},
		stderr:   &bytes.Buffer{},
	}
	args := []string{"server", "issue", "--issuer", "op://infra/tls", "--cn", "api.example.com", "--san", "api.example.com", "--out", "op://apps/api-tls"}
	if code := run(args, deps); code != 0 {
		t.Fatalf("server issue exit %d", code)
	}
	before := getLeaf(t, fake, "op://apps/api-tls")

	plain := run(args, deps)
	forced := run(append(args, "--force"), deps)

	if plain != 1 || forced != 1 {
		t.Fatalf("expected exit 1 twice, got %d and %d", plain, forced)
	}
	after := getLeaf(t, fake, "op://apps/api-tls")
	if fake.Len() != 2 || !bytes.Equal(before.ChainPEM, after.ChainPEM) || !bytes.Equal(before.KeyPEM, after.KeyPEM) {
		t.Fatalf("existing item changed or duplicated: %d items", fake.Len())
	}
}

func TestCertctlFetchPKCS12(t *testing.T) {
	fake := opfake.New()
	seedIssuer(t, fake, "op://infra/tls", makeFakeIssuerEKU(t, x509.ExtKeyUsageServerAuth))
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return fake.Router() },
		lookup: func(k string) (string, bool) {
			if k == "P12_PASS" {
				return "super-secret-p12", true
			}
			return "", false
		},
		stdout: &outBuf,
		stderr: &errBuf,
	}

	if code := run([]string{
		"server", "issue",
		"--issuer", "op://infra/tls",
		"--cn", "api.example.com",
		"--san", "api.example.com",
		"--out", "op://apps/api-tls",
	}, deps); code != 0 {
		t.Fatalf("server issue failed: %s", errBuf.String())
	}

	outDir := t.TempDir()
	outBuf.Reset()
	errBuf.Reset()
	if code := run([]string{
		"fetch",
		"--ref", "op://apps/api-tls",
		"--out", outDir,
		"--format", "pkcs12",
		"--password-env", "P12_PASS",
	}, deps); code != 0 {
		t.Fatalf("fetch pkcs12 failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(outBuf.String()+errBuf.String(), "super-secret-p12") {
		t.Fatal("password leaked to output")
	}

	p12Path := filepath.Join(outDir, "api-tls.p12")
	info, err := os.Stat(p12Path)
	if err != nil {
		t.Fatalf("stat %s: %v", p12Path, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "api-tls.p12" {
		t.Fatalf("expected only api-tls.p12 in %s, got %v", outDir, entries)
	}
	data, err := os.ReadFile(p12Path)
	if err != nil || len(data) == 0 || data[0] != 0x30 {
		t.Fatalf("expected non-empty DER PKCS12 file, len=%d err=%v", len(data), err)
	}

	// Existing file refused without --force.
	outBuf.Reset()
	errBuf.Reset()
	if code := run([]string{
		"fetch",
		"--ref", "op://apps/api-tls",
		"--out", outDir,
		"--format", "pkcs12",
		"--password-env", "P12_PASS",
	}, deps); code != 1 {
		t.Fatalf("expected exit 1 when .p12 exists without --force, got %d", code)
	}

	// Overwrite with --force and --password-stdin (CRLF stripped).
	deps.stdin = strings.NewReader("stdin-secret\r\n")
	outBuf.Reset()
	errBuf.Reset()
	if code := run([]string{
		"fetch",
		"--ref", "op://apps/api-tls",
		"--out", outDir,
		"--format", "pkcs12",
		"--password-stdin",
		"--force",
	}, deps); code != 0 {
		t.Fatalf("fetch pkcs12 --force --password-stdin failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(outBuf.String()+errBuf.String(), "stdin-secret") {
		t.Fatal("stdin password leaked to output")
	}
}

func TestCertctlCATruststore(t *testing.T) {
	issuer := makeFakeIssuerEKU(t, x509.ExtKeyUsageServerAuth)
	fake := opfake.New()
	seedIssuer(t, fake, "op://infra/tls", issuer)
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return fake.Router() },
		lookup: func(k string) (string, bool) {
			if k == "TS_PASS" {
				return "truststore-secret", true
			}
			return "", false
		},
		stdout: &outBuf,
		stderr: &errBuf,
	}

	outDir := t.TempDir()
	tsPath := filepath.Join(outDir, "truststore.p12")
	if code := run([]string{
		"ca", "truststore",
		"--ref", "op://infra/tls",
		"--out", tsPath,
		"--password-env", "TS_PASS",
	}, deps); code != 0 {
		t.Fatalf("ca truststore failed (%d): %s", code, errBuf.String())
	}
	if strings.Contains(outBuf.String()+errBuf.String(), "truststore-secret") {
		t.Fatal("password leaked to output")
	}
	info, err := os.Stat(tsPath)
	if err != nil {
		t.Fatalf("stat %s: %v", tsPath, err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("expected mode 0644, got %o", info.Mode().Perm())
	}
	data, err := os.ReadFile(tsPath)
	if err != nil || len(data) == 0 || data[0] != 0x30 {
		t.Fatalf("expected non-empty DER PKCS12 truststore, len=%d err=%v", len(data), err)
	}

	// Refuses existing file without --force.
	if code := run([]string{
		"ca", "truststore",
		"--ref", "op://infra/tls",
		"--out", tsPath,
		"--password-env", "TS_PASS",
	}, deps); code != 1 {
		t.Fatalf("expected exit 1 for existing truststore without --force, got %d", code)
	}

	// Local .crt ref with --force and --password-stdin.
	caFile := filepath.Join(outDir, "ca.crt")
	if err := os.WriteFile(caFile, issuer.ChainPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	deps.stdin = strings.NewReader("stdin-ts-secret\n")
	outBuf.Reset()
	errBuf.Reset()
	if code := run([]string{
		"ca", "truststore",
		"--ref", caFile,
		"--out", tsPath,
		"--password-stdin",
		"--force",
	}, deps); code != 0 {
		t.Fatalf("ca truststore from local .crt failed (%d): %s", code, errBuf.String())
	}
}

func TestCertctlPKCS12ValidationErrors(t *testing.T) {
	fake := opfake.New()
	storeCalls := 0
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { storeCalls++; return fake.Router() },
		lookup: func(k string) (string, bool) {
			if k == "EMPTY_VAR" {
				return "", true
			}
			if k == "OK_VAR" {
				return "secret", true
			}
			return "", false
		},
		stdin:  strings.NewReader(""),
		stdout: &outBuf,
		stderr: &errBuf,
	}

	cases := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"fetch pkcs12 missing password", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--format", "pkcs12"}, ""},
		{"fetch pkcs12 both password sources", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--format", "pkcs12", "--password-env", "OK_VAR", "--password-stdin"}, "secret\n"},
		{"fetch unknown format", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--format", "der"}, ""},
		{"fetch pem with password-env", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--password-env", "OK_VAR"}, ""},
		{"fetch pem with password-stdin", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--password-stdin"}, "secret\n"},
		{"fetch pkcs12 unset env", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--format", "pkcs12", "--password-env", "MISSING_VAR"}, ""},
		{"fetch pkcs12 empty env", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--format", "pkcs12", "--password-env", "EMPTY_VAR"}, ""},
		{"fetch pkcs12 empty stdin", []string{"fetch", "--ref", "op://a/b", "--out", "/tmp/x", "--format", "pkcs12", "--password-stdin"}, "\n"},
		{"ca truststore missing password", []string{"ca", "truststore", "--ref", "op://a/b", "--out", "/tmp/ts.p12"}, ""},
		{"ca truststore both password sources", []string{"ca", "truststore", "--ref", "op://a/b", "--out", "/tmp/ts.p12", "--password-env", "OK_VAR", "--password-stdin"}, "secret\n"},
		{"ca truststore empty stdin", []string{"ca", "truststore", "--ref", "op://a/b", "--out", "/tmp/ts.p12", "--password-stdin"}, "\r\n"},
	}

	for _, tc := range cases {
		outBuf.Reset()
		errBuf.Reset()
		deps.stdin = strings.NewReader(tc.stdin)
		if code := run(tc.args, deps); code != 2 {
			t.Fatalf("%s: expected exit 2, got %d (stderr=%s)", tc.name, code, errBuf.String())
		}
	}
	if storeCalls != 0 || fake.Calls != 0 {
		t.Fatalf("expected no store access on validation errors, got storeCalls=%d calls=%d", storeCalls, fake.Calls)
	}
}

func TestHelpAndVersionExitZeroWithoutStoreAccess(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"help", []string{"--help"}, "Usage: certctl"},
		{"subcommand help", []string{"ca", "init", "--help"}, "Usage: certctl ca init"},
		{"version", []string{"--version"}, buildVersion() + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			deps := runtimeDeps{
				newStore: func(store.LookupEnv) store.Store {
					t.Fatal("store must not be created")
					return nil
				},
				lookup: func(string) (string, bool) { return "", false },
				stdout: &outBuf,
				stderr: &errBuf,
			}
			if code := run(tt.args, deps); code != 0 {
				t.Fatalf("exit code = %d, want 0; stderr: %s", code, errBuf.String())
			}
			if !strings.Contains(outBuf.String(), tt.want) {
				t.Errorf("stdout = %q, want it to contain %q", outBuf.String(), tt.want)
			}
			if errBuf.Len() != 0 {
				t.Errorf("stderr = %q, want empty", errBuf.String())
			}
		})
	}

	t.Run("ldflags version override", func(t *testing.T) {
		prev := version
		version = "v1.2.3"
		t.Cleanup(func() { version = prev })

		var outBuf, errBuf bytes.Buffer
		deps := runtimeDeps{
			newStore: func(store.LookupEnv) store.Store {
				t.Fatal("store must not be created")
				return nil
			},
			lookup: func(string) (string, bool) { return "", false },
			stdout: &outBuf,
			stderr: &errBuf,
		}
		if code := run([]string{"--version"}, deps); code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr: %s", code, errBuf.String())
		}
		if outBuf.String() != "v1.2.3\n" {
			t.Errorf("stdout = %q, want %q", outBuf.String(), "v1.2.3\n")
		}
		if errBuf.Len() != 0 {
			t.Errorf("stderr = %q, want empty", errBuf.String())
		}
	})
}
