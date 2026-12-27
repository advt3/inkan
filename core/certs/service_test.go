package certs_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1password/onepassword-sdk-go"
	"github.com/advt3/inkan/core/audit"
	"github.com/advt3/inkan/core/certs"
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/store"
	"github.com/advt3/inkan/internal/opfake"
	"go.step.sm/crypto/pemutil"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func seedIssuer(t *testing.T, st *store.Router, ref string, b *store.IssuerBundle) {
	t.Helper()
	if err := st.PutIssuer(context.Background(), ref, *b); err != nil {
		t.Fatal(err)
	}
}

func getLeaf(t *testing.T, st *store.Router, ref string) *store.LeafBundle {
	t.Helper()
	b, err := st.GetLeaf(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// createLeafItem stores a leaf item that PutLeaf would refuse to write.
func createLeafItem(t *testing.T, fake *opfake.Client, vault, title string, chain, key []byte) {
	t.Helper()
	_, err := fake.CreateItem(context.Background(), onepassword.ItemCreateParams{
		VaultID:  vault,
		Title:    title,
		Sections: []onepassword.ItemSection{{ID: "certificate"}},
		Files: []onepassword.FileCreateParams{
			{Name: "chain.crt", Content: chain, SectionID: "certificate", FieldID: "chain"},
			{Name: "key.pem", Content: key, SectionID: "certificate", FieldID: "key"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func buildCA(t *testing.T, eku []x509.ExtKeyUsage, interNotAfter time.Time, interIsCA bool, selfSignRoot bool) *store.IssuerBundle {
	t.Helper()
	now := time.Now().UTC().Add(-time.Hour)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "example-root-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(20 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	var rootDER []byte
	if selfSignRoot {
		rootDER, err = x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	} else {
		extKey, err2 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err2 != nil {
			t.Fatal(err2)
		}
		extTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(99),
			Subject:               pkix.Name{CommonName: "external-parent"},
			NotBefore:             now,
			NotAfter:              now.Add(20 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		rootDER, err = x509.CreateCertificate(rand.Reader, rootTmpl, extTmpl, &rootKey.PublicKey, extKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var ku x509.KeyUsage
	if interIsCA {
		ku = x509.KeyUsageCertSign
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "example-inter-ca"},
		NotBefore:             now,
		NotAfter:              interNotAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  interIsCA,
		MaxPathLenZero:        interIsCA,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...,
	)
	pass := []byte("ca-pass")
	blk, err := pemutil.Serialize(interKey, pemutil.WithPassword(pass))
	if err != nil {
		t.Fatal(err)
	}
	return &store.IssuerBundle{
		ChainPEM: chainPEM,
		KeyPEM:   pem.EncodeToMemory(blk),
		Password: pass,
	}
}

func TestClientIssueChainAndAudit(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := opfake.New()
	st := fake.Router()
	seedIssuer(t, st, "op://infra/example-mqtt-ca", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(10*365*24*time.Hour), true, true))

	outDir := t.TempDir()
	csvPath := filepath.Join(outDir, "issued-certs.csv")
	svc := certs.NewService(st, &audit.CSVSink{Path: csvPath}, func() time.Time { return now })

	res, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{
		IssuerRef: "op://infra/example-mqtt-ca",
		CN:        "device-001",
		OutRef:    outDir,
	})
	if err != nil {
		t.Fatalf("IssueClient failed: %v", err)
	}

	keyInfo, err := os.Stat(filepath.Join(outDir, "device-001.key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected device-001.key mode 0600, got %v err=%v", keyInfo, err)
	}
	crtInfo, err := os.Stat(filepath.Join(outDir, "device-001.crt"))
	if err != nil || crtInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected device-001.crt mode 0644, got %v err=%v", crtInfo, err)
	}
	rootInfo, err := os.Stat(filepath.Join(outDir, "root.crt"))
	if err != nil || rootInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected root.crt mode 0644, got %v err=%v", rootInfo, err)
	}

	crtBytes, _ := os.ReadFile(filepath.Join(outDir, "device-001.crt"))
	rootBytes, _ := os.ReadFile(filepath.Join(outDir, "root.crt"))
	leafChain, err := pki.ParseChainPEM(crtBytes)
	if err != nil || len(leafChain) != 2 {
		t.Fatalf("expected leaf+intermediate in crt, got len=%d err=%v", len(leafChain), err)
	}
	roots, err := pki.ParseChainPEM(rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	verifyChain := append(leafChain[1:], roots[0])
	if err := pki.VerifyLeafChain(leafChain[0], verifyChain, x509.ExtKeyUsageClientAuth, now); err != nil {
		t.Fatalf("leaf failed verification to root: %v", err)
	}

	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("expected header + 1 row, got %d err=%v", len(rows), err)
	}
	if rows[1][0] != res.Serial || rows[1][1] != "device-001" {
		t.Fatalf("unexpected csv row: %v", rows[1])
	}
}

func TestServerIssueFetchAndStatus(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := opfake.New()
	st := fake.Router()
	seedIssuer(t, st, "op://infra/example-tls-ca", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(5*365*24*time.Hour), true, true))

	svc := certs.NewService(st, nil, func() time.Time { return now })
	leafRef := "op://infra/api.example.test"
	res, err := svc.IssueServer(context.Background(), certs.IssueServerRequest{
		IssuerRef: "op://infra/example-tls-ca",
		CN:        "api.example.test",
		SANs:      []string{"api.example.test", "10.10.1.2"},
		OutRef:    leafRef,
	})
	if err != nil {
		t.Fatalf("IssueServer failed: %v", err)
	}

	fetchDir := t.TempDir()
	if err := svc.Fetch(context.Background(), certs.FetchRequest{
		Ref:    leafRef,
		OutDir: fetchDir,
	}); err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}

	keyInfo, err := os.Stat(filepath.Join(fetchDir, "api.example.test.key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key, got %v err=%v", keyInfo, err)
	}
	crtInfo, err := os.Stat(filepath.Join(fetchDir, "api.example.test.crt"))
	if err != nil || crtInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected 0644 crt, got %v err=%v", crtInfo, err)
	}

	stRes, err := svc.Status(context.Background(), leafRef)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if stRes.Subject != "api.example.test" || stRes.Serial != res.Serial || len(stRes.SANs) != 2 || stRes.DaysLeft < 824 {
		t.Fatalf("unexpected status result: %+v", stRes)
	}
}

func TestRejectsInvalidInputsAndPreservesState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := opfake.New()
	st := fake.Router()
	seedIssuer(t, st, "op://infra/tls", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, now.Add(5*365*24*time.Hour), true, true))
	seedIssuer(t, st, "op://infra/expired", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-time.Hour), true, true))
	seedIssuer(t, st, "op://infra/non-ca", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), false, true))
	seedIssuer(t, st, "op://infra/rauc", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(365*24*time.Hour), true, true))
	seedIssuer(t, st, "op://infra/bad-root", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), true, false))
	seedIssuer(t, st, "op://infra/other-root", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), true, true))
	plain := *buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), true, true)
	plainKey, err := pemutil.ParseKey(plain.KeyPEM, pemutil.WithPassword(plain.Password))
	if err != nil {
		t.Fatal(err)
	}
	plainBlk, err := pemutil.Serialize(plainKey)
	if err != nil {
		t.Fatal(err)
	}
	plain.KeyPEM = pem.EncodeToMemory(plainBlk)
	seedIssuer(t, st, "op://infra/plain-key", &plain)

	outDir := t.TempDir()
	csvPath := filepath.Join(outDir, "issued-certs.csv")
	svc := certs.NewService(st, &audit.CSVSink{Path: csvPath}, func() time.Time { return now })

	// Seed an existing leaf + CSV row to verify they stay untouched on failures.
	if _, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{
		IssuerRef: "op://infra/tls",
		CN:        "existing-dev",
		OutRef:    outDir,
	}); err != nil {
		t.Fatalf("seed IssueClient failed: %v", err)
	}
	origCrt, _ := os.ReadFile(filepath.Join(outDir, "existing-dev.crt"))
	origKey, _ := os.ReadFile(filepath.Join(outDir, "existing-dev.key"))
	origCSV, _ := os.ReadFile(csvPath)
	origRoot, _ := os.ReadFile(filepath.Join(outDir, "root.crt"))

	cases := []struct {
		name string
		fn   func() error
	}{
		{"negative days", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "d1", OutRef: outDir, Days: -1})
			return err
		}},
		{"past issuer expiry", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/expired", CN: "d1", OutRef: outDir, Days: 1})
			return err
		}},
		{"missing CN", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "", OutRef: outDir, Days: 10})
			return err
		}},
		{"missing SAN", func() error {
			_, err := svc.IssueServer(context.Background(), certs.IssueServerRequest{IssuerRef: "op://infra/tls", CN: "srv", SANs: nil, OutRef: outDir, Days: 10})
			return err
		}},
		{"non-self-signed root", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/bad-root", CN: "d1", OutRef: outDir, Days: 10})
			return err
		}},
		{"non-CA issuer", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/non-ca", CN: "d1", OutRef: outDir, Days: 10})
			return err
		}},
		{"wrong EKU issuer", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/rauc", CN: "d1", OutRef: outDir, Days: 10})
			return err
		}},
		{"non-op issuer ref", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "/tmp/ca", CN: "d1", OutRef: outDir, Days: 10})
			return err
		}},
		{"existing leaf without force", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "existing-dev", OutRef: outDir, Days: 10})
			return err
		}},
		{"unencrypted issuer key", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/plain-key", CN: "d1", OutRef: outDir, Days: 10})
			return err
		}},
		{"path traversal CN", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "../escape", OutRef: outDir, Days: 10})
			return err
		}},
		{"CN collides with root.crt", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "root", OutRef: outDir, Days: 10})
			return err
		}},
		{"different root.crt without force", func() error {
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/other-root", CN: "d1", OutRef: outDir, Days: 10})
			return err
		}},
		{"failing store", func() error {
			fake.CreateErr = errors.New("injected store failure")
			defer func() { fake.CreateErr = nil }()
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "d2", OutRef: "op://infra/d2", Days: 10})
			return err
		}},
		{"missing fetch ref", func() error {
			return svc.Fetch(context.Background(), certs.FetchRequest{Ref: "op://infra/missing", OutDir: outDir})
		}},
		{"corrupt cert status", func() error {
			badPath := filepath.Join(outDir, "corrupt.crt")
			_ = os.WriteFile(badPath, []byte("not-a-pem"), 0o644)
			_, err := svc.Status(context.Background(), badPath)
			return err
		}},
		{"expired cert status", func() error {
			futureSvc := certs.NewService(st, nil, func() time.Time { return now.Add(10 * 365 * 24 * time.Hour) })
			_, err := futureSvc.Status(context.Background(), filepath.Join(outDir, "existing-dev.crt"))
			return err
		}},
	}

	for _, tc := range cases {
		if err := tc.fn(); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}

	gotCrt, _ := os.ReadFile(filepath.Join(outDir, "existing-dev.crt"))
	gotKey, _ := os.ReadFile(filepath.Join(outDir, "existing-dev.key"))
	gotCSV, _ := os.ReadFile(csvPath)
	gotRoot, _ := os.ReadFile(filepath.Join(outDir, "root.crt"))
	if string(gotCrt) != string(origCrt) || string(gotKey) != string(origKey) || string(gotCSV) != string(origCSV) || string(gotRoot) != string(origRoot) {
		t.Fatal("existing cert, key, root, or CSV was modified after rejected operations")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(outDir), "escape.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("path traversal CN wrote outside the output dir: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "d1.crt")); !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("unexpected file created for failed issuance: err=%v", err)
	}
}

func TestIssueCodeSigningStoresLeaf(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := opfake.New()
	st := fake.Router()
	seedIssuer(t, st, "op://infra/rauc", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(5*365*24*time.Hour), true, true))
	svc := certs.NewService(st, nil, func() time.Time { return now })

	res, err := svc.IssueCodeSigning(context.Background(), certs.IssueCodeSigningRequest{
		IssuerRef: "op://infra/rauc",
		CN:        "example-codesign",
		OutRef:    "op://infra/example-codesign",
	})
	if err != nil {
		t.Fatalf("IssueCodeSigning failed: %v", err)
	}
	if fake.Len() != 2 {
		t.Fatalf("expected the issuer and one stored leaf, got %d items", fake.Len())
	}
	b := getLeaf(t, st, "op://infra/example-codesign")
	if b.Name != "example-codesign" || len(b.ChainPEM) == 0 {
		t.Fatalf("unexpected bundle: name=%q", b.Name)
	}
	if blk, _ := pem.Decode(b.KeyPEM); blk == nil || blk.Type == "ENCRYPTED PRIVATE KEY" {
		t.Fatal("leaf key must be an unencrypted PEM")
	}
	chain, err := pki.ParseChainPEM(b.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf := chain[0]
	if !leaf.NotAfter.Equal(now.Add(825 * 24 * time.Hour)) {
		t.Fatalf("NotAfter = %s, want now+825d", leaf.NotAfter)
	}
	if res.Serial != strings.ToLower(leaf.SerialNumber.Text(16)) || !res.NotAfter.Equal(leaf.NotAfter) {
		t.Fatalf("result mismatch: %+v", res)
	}
}

func TestIssueCodeSigningRejectsInvalidAndPreservesState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := opfake.New()
	st := fake.Router()
	seedIssuer(t, st, "op://infra/rauc", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(5*365*24*time.Hour), true, true))
	seedIssuer(t, st, "op://infra/tls", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(5*365*24*time.Hour), true, true))
	createLeafItem(t, fake, "infra", "existing", []byte("old-chain"), []byte("old-key"))
	svc := certs.NewService(st, nil, func() time.Time { return now })

	cases := []struct {
		name string
		req  certs.IssueCodeSigningRequest
		want error
		msg  string
	}{
		{"non-op issuer", certs.IssueCodeSigningRequest{IssuerRef: "/tmp/ca", CN: "cs", OutRef: "op://infra/new"}, nil, "op://"},
		{"non-op out", certs.IssueCodeSigningRequest{IssuerRef: "op://infra/rauc", CN: "cs", OutRef: "/tmp/out"}, nil, "op://"},
		{"empty out", certs.IssueCodeSigningRequest{IssuerRef: "op://infra/rauc", CN: "cs"}, nil, "op://"},
		{"negative days", certs.IssueCodeSigningRequest{IssuerRef: "op://infra/rauc", CN: "cs", OutRef: "op://infra/new", Days: -1}, nil, "days must be positive"},
		{"issuer without codeSigning", certs.IssueCodeSigningRequest{IssuerRef: "op://infra/tls", CN: "cs", OutRef: "op://infra/new"}, nil, "incompatible key usage"},
		{"existing item", certs.IssueCodeSigningRequest{IssuerRef: "op://infra/rauc", CN: "cs", OutRef: "op://infra/existing"}, store.ErrAlreadyExists, ""},
	}
	for _, tc := range cases {
		res, err := svc.IssueCodeSigning(context.Background(), tc.req)
		if err == nil || res != nil {
			t.Fatalf("%s: expected error and nil result, got res=%v err=%v", tc.name, res, err)
		}
		if tc.msg != "" && !strings.Contains(err.Error(), tc.msg) {
			t.Fatalf("%s: error %q missing %q", tc.name, err, tc.msg)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.want, err)
		}
	}
	if fake.Len() != 3 {
		t.Fatalf("store gained or lost items: %d", fake.Len())
	}
	got := getLeaf(t, st, "op://infra/existing")
	if string(got.ChainPEM) != "old-chain" || string(got.KeyPEM) != "old-key" {
		t.Fatal("existing item was modified")
	}
}

func TestFetchNamesFilesAfterItemTitle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	st := opfake.New().Router()
	seedIssuer(t, st, "op://infra/tls", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(5*365*24*time.Hour), true, true))
	svc := certs.NewService(st, nil, func() time.Time { return now })
	if _, err := svc.IssueServer(context.Background(), certs.IssueServerRequest{
		IssuerRef: "op://infra/tls",
		CN:        "api.example.com",
		SANs:      []string{"api.example.com"},
		OutRef:    "op://apps/api-tls",
	}); err != nil {
		t.Fatalf("IssueServer: %v", err)
	}
	outDir := t.TempDir()

	err := svc.Fetch(context.Background(), certs.FetchRequest{Ref: "op://apps/api-tls", OutDir: outDir})

	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != "api-tls.crt" || entries[1].Name() != "api-tls.key" {
		t.Fatalf("expected only api-tls.crt and api-tls.key, got %v", entries)
	}
}

func TestServicePKCS12Export(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fake := opfake.New()
	st := fake.Router()
	seedIssuer(t, st, "op://infra/tls", buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(5*365*24*time.Hour), true, true))
	svc := certs.NewService(st, nil, func() time.Time { return now })

	if _, err := svc.IssueServer(context.Background(), certs.IssueServerRequest{
		IssuerRef: "op://infra/tls",
		CN:        "api.example.com",
		SANs:      []string{"api.example.com"},
		OutRef:    "op://apps/api-tls",
	}); err != nil {
		t.Fatalf("IssueServer: %v", err)
	}
	leafBundle := getLeaf(t, st, "op://apps/api-tls")

	const password = "p12-test-password"

	// Good Fetch (pkcs12).
	fetchDir := t.TempDir()
	if err := svc.Fetch(context.Background(), certs.FetchRequest{
		Ref:      "op://apps/api-tls",
		OutDir:   fetchDir,
		Format:   "pkcs12",
		Password: password,
	}); err != nil {
		t.Fatalf("Fetch(pkcs12): %v", err)
	}
	p12Path := filepath.Join(fetchDir, "api-tls.p12")
	info, err := os.Stat(p12Path)
	if err != nil {
		t.Fatalf("stat %s: %v", p12Path, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}
	entries, err := os.ReadDir(fetchDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "api-tls.p12" {
		t.Fatalf("unexpected files in fetch dir: %v", entries)
	}
	p12Bytes, err := os.ReadFile(p12Path)
	if err != nil {
		t.Fatal(err)
	}
	decKey, decLeaf, decCAs, err := pkcs12.DecodeChain(p12Bytes, password)
	if err != nil {
		t.Fatalf("DecodeChain: %v", err)
	}
	ecKey, ok := decKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", decKey)
	}
	wantChain, err := pki.ParseChainPEM(leafBundle.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !ecKey.PublicKey.Equal(wantChain[0].PublicKey) || !bytes.Equal(decLeaf.Raw, wantChain[0].Raw) || len(decCAs) != 1 {
		t.Fatal("decoded keystore contents mismatch")
	}

	// Existing file without --force returns store.ErrAlreadyExists.
	err = svc.Fetch(context.Background(), certs.FetchRequest{
		Ref:      "op://apps/api-tls",
		OutDir:   fetchDir,
		Format:   "pkcs12",
		Password: password,
	})
	if !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("expected store.ErrAlreadyExists, got %v", err)
	}
	if err := svc.Fetch(context.Background(), certs.FetchRequest{
		Ref:      "op://apps/api-tls",
		OutDir:   fetchDir,
		Format:   "pkcs12",
		Password: password,
		Force:    true,
	}); err != nil {
		t.Fatalf("Fetch(pkcs12, Force): %v", err)
	}

	// Good ExportTruststore.
	tsDir := t.TempDir()
	tsPath := filepath.Join(tsDir, "truststore.p12")
	if err := svc.ExportTruststore(context.Background(), certs.TruststoreRequest{
		Ref:      "op://infra/tls",
		OutPath:  tsPath,
		Password: password,
	}); err != nil {
		t.Fatalf("ExportTruststore: %v", err)
	}
	tsInfo, err := os.Stat(tsPath)
	if err != nil {
		t.Fatalf("stat %s: %v", tsPath, err)
	}
	if tsInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected truststore mode 0644, got %o", tsInfo.Mode().Perm())
	}
	tsBytes, err := os.ReadFile(tsPath)
	if err != nil {
		t.Fatal(err)
	}
	tsCerts, err := pkcs12.DecodeTrustStore(tsBytes, password)
	if err != nil {
		t.Fatalf("DecodeTrustStore: %v", err)
	}
	if len(tsCerts) != 2 {
		t.Fatalf("expected 2 CA certs in truststore, got %d", len(tsCerts))
	}
	err = svc.ExportTruststore(context.Background(), certs.TruststoreRequest{
		Ref:      "op://infra/tls",
		OutPath:  tsPath,
		Password: password,
	})
	if !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("expected store.ErrAlreadyExists for truststore, got %v", err)
	}

	// Bad inputs leave directories unchanged.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherBlock, err := pemutil.Serialize(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	createLeafItem(t, fake, "apps", "bad-pem", []byte("not pem"), leafBundle.KeyPEM)
	createLeafItem(t, fake, "apps", "mismatch", leafBundle.ChainPEM, pem.EncodeToMemory(otherBlock))
	seedIssuer(t, st, "op://infra/bad-ca", &store.IssuerBundle{ChainPEM: []byte("not pem"), KeyPEM: []byte("k"), Password: []byte("p")})
	leafOnly := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wantChain[0].Raw})
	seedIssuer(t, st, "op://infra/leaf-only", &store.IssuerBundle{ChainPEM: leafOnly, KeyPEM: []byte("k"), Password: []byte("p")})

	emptyDir := t.TempDir()
	badFetchReqs := []certs.FetchRequest{
		{Ref: "op://apps/api-tls", OutDir: emptyDir, Format: "pkcs12", Password: ""},
		{Ref: "op://apps/bad-pem", OutDir: emptyDir, Format: "pkcs12", Password: password},
		{Ref: "op://apps/mismatch", OutDir: emptyDir, Format: "pkcs12", Password: password},
	}
	for i, req := range badFetchReqs {
		if err := svc.Fetch(context.Background(), req); err == nil {
			t.Fatalf("badFetchReqs[%d]: expected error", i)
		}
	}
	badTSReqs := []certs.TruststoreRequest{
		{Ref: "op://infra/tls", OutPath: filepath.Join(emptyDir, "ts.p12"), Password: ""},
		{Ref: "op://infra/bad-ca", OutPath: filepath.Join(emptyDir, "ts.p12"), Password: password},
		{Ref: "op://infra/leaf-only", OutPath: filepath.Join(emptyDir, "ts.p12"), Password: password},
	}
	for i, req := range badTSReqs {
		if err := svc.ExportTruststore(context.Background(), req); err == nil {
			t.Fatalf("badTSReqs[%d]: expected error", i)
		}
	}
	if left, err := os.ReadDir(emptyDir); err != nil || len(left) != 0 {
		t.Fatalf("expected emptyDir to remain unchanged, got %v (err=%v)", left, err)
	}
}
