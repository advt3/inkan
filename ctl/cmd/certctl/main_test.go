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
	"testing"
	"time"

	"github.com/advt3/inkan/core/store"
	"go.step.sm/crypto/pemutil"
)

type fakeStore struct {
	issuers map[string]*store.IssuerBundle
	fs      store.FSStore
}

func (f *fakeStore) GetIssuer(_ context.Context, ref string) (*store.IssuerBundle, error) {
	b, ok := f.issuers[ref]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (f *fakeStore) GetLeaf(ctx context.Context, ref string) (*store.LeafBundle, error) {
	return f.fs.GetLeaf(ctx, ref)
}

func (f *fakeStore) PutLeaf(ctx context.Context, ref string, bundle store.LeafBundle, force bool) error {
	return f.fs.PutLeaf(ctx, ref, bundle, force)
}

func makeFakeIssuer(t *testing.T) *store.IssuerBundle {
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
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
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
