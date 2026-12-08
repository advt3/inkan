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
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/advt3/inkan/core/store"
	"go.step.sm/crypto/pemutil"
)

type fakeStore struct {
	issuers map[string]*store.IssuerBundle
	secrets map[string]store.SecretBundle
	leaves  map[string]*store.LeafBundle
	puts    int
	fs      store.FSStore
}

func (f *fakeStore) GetIssuer(_ context.Context, ref string) (*store.IssuerBundle, error) {
	b, ok := f.issuers[ref]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (f *fakeStore) PutIssuer(_ context.Context, ref string, bundle store.IssuerBundle) error {
	if !store.IsOpRef(ref) {
		return fmt.Errorf("issuer ref %q must use op:// scheme", ref)
	}
	if _, exists := f.issuers[ref]; exists {
		return store.ErrAlreadyExists
	}
	cp := bundle
	f.issuers[ref] = &cp
	return nil
}

func (f *fakeStore) GetCAChain(ctx context.Context, ref string) ([]byte, error) {
	if store.IsOpRef(ref) {
		b, ok := f.issuers[ref]
		if !ok {
			return nil, os.ErrNotExist
		}
		return b.ChainPEM, nil
	}
	return f.fs.GetCAChain(ctx, ref)
}

func (f *fakeStore) GetLeaf(ctx context.Context, ref string) (*store.LeafBundle, error) {
	if store.IsOpRef(ref) {
		b, ok := f.leaves[ref]
		if !ok {
			return nil, os.ErrNotExist
		}
		return b, nil
	}
	return f.fs.GetLeaf(ctx, ref)
}

func (f *fakeStore) PutLeaf(ctx context.Context, ref string, bundle store.LeafBundle, force bool) error {
	f.puts++
	if store.IsOpRef(ref) {
		if _, exists := f.leaves[ref]; exists && !force {
			return store.ErrAlreadyExists
		}
		if f.leaves == nil {
			f.leaves = make(map[string]*store.LeafBundle)
		}
		cp := bundle
		f.leaves[ref] = &cp
		return nil
	}
	return f.fs.PutLeaf(ctx, ref, bundle, force)
}

func (f *fakeStore) PutSecret(_ context.Context, ref string, bundle store.SecretBundle) error {
	if !store.IsOpRef(ref) {
		return fmt.Errorf("secret ref %q must use op:// scheme", ref)
	}
	if f.secrets == nil {
		f.secrets = make(map[string]store.SecretBundle)
	}
	if _, exists := f.secrets[ref]; exists {
		return fmt.Errorf("%w: %s", store.ErrAlreadyExists, ref)
	}
	f.secrets[ref] = store.SecretBundle{
		Category: bundle.Category,
		Fields:   append([]store.SecretField(nil), bundle.Fields...),
	}
	return nil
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
	st := &fakeStore{
		issuers: map[string]*store.IssuerBundle{
			"op://infra/mqtt": makeFakeIssuer(t),
		},
	}
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return st },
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
	st := &fakeStore{
		issuers: make(map[string]*store.IssuerBundle),
	}
	var outBuf, errBuf bytes.Buffer
	var ranCmd string
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return st },
		lookup:   func(string) (string, bool) { return "", false },
		runner: func(_ context.Context, name string, _ ...string) error {
			ranCmd = name
			return nil
		},
		stdout: &outBuf,
		stderr: &errBuf,
	}

	// 1. ca init
	code := run([]string{"ca", "init", "--cn", "kahua-root", "--out", "op://infra/root"}, deps)
	if code != 0 {
		t.Fatalf("ca init exit %d: %s", code, errBuf.String())
	}
	assertCAOutput(t, outBuf.String(), "op://infra/root", string(st.issuers["op://infra/root"].Password))

	// 2. ca issue-intermediate
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"ca", "issue-intermediate",
		"--issuer", "op://infra/root",
		"--cn", "kahua-tls",
		"--eku", "serverAuth",
		"--eku", "clientAuth",
		"--out", "op://infra/tls-v1",
	}, deps)
	if code != 0 {
		t.Fatalf("ca issue-intermediate exit %d: %s", code, errBuf.String())
	}
	assertCAOutput(t, outBuf.String(), "op://infra/tls-v1", string(st.issuers["op://infra/tls-v1"].Password))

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
	assertCAOutput(t, outBuf.String(), "op://infra/tls-v2", string(st.issuers["op://infra/tls-v2"].Password))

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
	st := &fakeStore{
		issuers: make(map[string]*store.IssuerBundle),
		secrets: make(map[string]store.SecretBundle),
	}
	var outBuf, errBuf bytes.Buffer
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { return st },
		lookup:   func(string) (string, bool) { return "", false },
		stdout:   &outBuf,
		stderr:   &errBuf,
	}

	// 1. Valid call creates item and prints ref= and fields= without any secret value.
	code := run([]string{
		"secret", "generate",
		"--out", "op://v/kahua-update-server",
		"--category", "login",
		"--set", "username=hawkbitadmin",
		"--field", "password=hex:16",
		"--field", "db_password=hex:24",
	}, deps)
	if code != 0 {
		t.Fatalf("secret generate exit %d: %s", code, errBuf.String())
	}
	out := outBuf.String()
	if !strings.Contains(out, "ref=op://v/kahua-update-server") || !strings.Contains(out, "fields=username,password,db_password") {
		t.Fatalf("unexpected stdout: %q", out)
	}
	b := st.secrets["op://v/kahua-update-server"]
	for _, f := range b.Fields {
		if f.Concealed && strings.Contains(out, f.Value) {
			t.Fatalf("stdout leaked generated secret value for %s", f.Name)
		}
	}

	// 2. --if-missing on existing item exits 0 and prints status=exists.
	outBuf.Reset()
	errBuf.Reset()
	code = run([]string{
		"secret", "generate",
		"--out", "op://v/kahua-update-server",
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
		"--out", "op://v/kahua-update-server",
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
	st := &fakeStore{
		issuers: map[string]*store.IssuerBundle{
			"op://infra/rauc": makeFakeIssuerEKU(t, x509.ExtKeyUsageCodeSigning),
		},
	}
	var outBuf, errBuf bytes.Buffer
	storeCalls := 0
	deps := runtimeDeps{
		newStore: func(store.LookupEnv) store.Store { storeCalls++; return st },
		lookup:   func(string) (string, bool) { return "", false },
		stdout:   &outBuf,
		stderr:   &errBuf,
	}
	args := []string{
		"codesign", "issue",
		"--issuer", "op://infra/rauc",
		"--cn", "kova-rauc-signing",
		"--out", "op://v/kova-rauc-signing",
	}

	if code := run(args, deps); code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
	}
	out := outBuf.String()
	if !strings.HasPrefix(out, "serial=") || !strings.Contains(out, " not_after=") || strings.Count(out, "\n") != 1 {
		t.Fatalf("unexpected stdout: %q", out)
	}
	bundle := st.leaves["op://v/kova-rauc-signing"]
	if bundle == nil {
		t.Fatal("leaf not stored")
	}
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
	storeCalls, st.puts = 0, 0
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
	if storeCalls != 0 || st.puts != 0 {
		t.Fatalf("store used on usage error: newStore=%d puts=%d", storeCalls, st.puts)
	}
}
