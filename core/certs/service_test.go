package certs_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/advt3/inkan/core/audit"
	"github.com/advt3/inkan/core/certs"
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/store"
	"go.step.sm/crypto/pemutil"
)

type memStore struct {
	issuers map[string]*store.IssuerBundle
	leaves  map[string]*store.LeafBundle
	fs      store.FSStore
	failPut bool
	puts    int
}

func newMemStore() *memStore {
	return &memStore{
		issuers: make(map[string]*store.IssuerBundle),
		leaves:  make(map[string]*store.LeafBundle),
	}
}

func (m *memStore) GetIssuer(_ context.Context, ref string) (*store.IssuerBundle, error) {
	b, ok := m.issuers[ref]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (m *memStore) PutIssuer(_ context.Context, ref string, bundle store.IssuerBundle) error {
	if m.failPut {
		return errors.New("injected store failure")
	}
	if !store.IsOpRef(ref) {
		return fmt.Errorf("issuer ref %q must use op:// scheme", ref)
	}
	if _, exists := m.issuers[ref]; exists {
		return store.ErrAlreadyExists
	}
	cp := bundle
	m.issuers[ref] = &cp
	return nil
}

func (m *memStore) GetCAChain(ctx context.Context, ref string) ([]byte, error) {
	if store.IsOpRef(ref) {
		b, ok := m.issuers[ref]
		if !ok {
			return nil, os.ErrNotExist
		}
		return b.ChainPEM, nil
	}
	return m.fs.GetCAChain(ctx, ref)
}

func (m *memStore) GetLeaf(ctx context.Context, ref string) (*store.LeafBundle, error) {
	if store.IsOpRef(ref) {
		b, ok := m.leaves[ref]
		if !ok {
			return nil, os.ErrNotExist
		}
		return b, nil
	}
	return m.fs.GetLeaf(ctx, ref)
}

func (m *memStore) PutLeaf(ctx context.Context, ref string, bundle store.LeafBundle, force bool) error {
	m.puts++
	if m.failPut {
		return errors.New("injected store failure")
	}
	if store.IsOpRef(ref) {
		if _, exists := m.leaves[ref]; exists && !force {
			return store.ErrAlreadyExists
		}
		cp := bundle
		m.leaves[ref] = &cp
		return nil
	}
	return m.fs.PutLeaf(ctx, ref, bundle, force)
}

func (m *memStore) PutSecret(_ context.Context, ref string, _ store.SecretBundle) error {
	if !store.IsOpRef(ref) {
		return fmt.Errorf("secret ref %q must use op:// scheme", ref)
	}
	return nil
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
		Subject:               pkix.Name{CommonName: "kahua-root-ca"},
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
		Subject:               pkix.Name{CommonName: "kahua-inter-ca"},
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
	st := newMemStore()
	st.issuers["op://infra/kahua-mqtt-ca"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(10*365*24*time.Hour), true, true)

	outDir := t.TempDir()
	csvPath := filepath.Join(outDir, "issued-certs.csv")
	svc := certs.NewService(st, &audit.CSVSink{Path: csvPath}, func() time.Time { return now })

	res, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{
		IssuerRef: "op://infra/kahua-mqtt-ca",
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
	st := newMemStore()
	st.issuers["op://infra/kahua-tls-ca"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(5*365*24*time.Hour), true, true)

	svc := certs.NewService(st, nil, func() time.Time { return now })
	leafRef := "op://infra/api.kahua.local"
	res, err := svc.IssueServer(context.Background(), certs.IssueServerRequest{
		IssuerRef: "op://infra/kahua-tls-ca",
		CN:        "api.kahua.local",
		SANs:      []string{"api.kahua.local", "10.10.1.2"},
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

	keyInfo, err := os.Stat(filepath.Join(fetchDir, "api.kahua.local.key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key, got %v err=%v", keyInfo, err)
	}
	crtInfo, err := os.Stat(filepath.Join(fetchDir, "api.kahua.local.crt"))
	if err != nil || crtInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected 0644 crt, got %v err=%v", crtInfo, err)
	}

	stRes, err := svc.Status(context.Background(), leafRef)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if stRes.Subject != "api.kahua.local" || stRes.Serial != res.Serial || len(stRes.SANs) != 2 || stRes.DaysLeft < 824 {
		t.Fatalf("unexpected status result: %+v", stRes)
	}
}

func TestRejectsInvalidInputsAndPreservesState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	st := newMemStore()
	st.issuers["op://infra/tls"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, now.Add(5*365*24*time.Hour), true, true)
	st.issuers["op://infra/expired"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-time.Hour), true, true)
	st.issuers["op://infra/non-ca"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), false, true)
	st.issuers["op://infra/rauc"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(365*24*time.Hour), true, true)
	st.issuers["op://infra/bad-root"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), true, false)
	st.issuers["op://infra/other-root"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(365*24*time.Hour), true, true)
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
	st.issuers["op://infra/plain-key"] = &plain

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
			st.failPut = true
			defer func() { st.failPut = false }()
			_, err := svc.IssueClient(context.Background(), certs.IssueClientRequest{IssuerRef: "op://infra/tls", CN: "d2", OutRef: outDir, Days: 10})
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
	st := newMemStore()
	st.issuers["op://infra/rauc"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(5*365*24*time.Hour), true, true)
	svc := certs.NewService(st, nil, func() time.Time { return now })

	res, err := svc.IssueCodeSigning(context.Background(), certs.IssueCodeSigningRequest{
		IssuerRef: "op://infra/rauc",
		CN:        "kova-rauc-signing",
		OutRef:    "op://infra/kova-rauc-signing",
	})
	if err != nil {
		t.Fatalf("IssueCodeSigning failed: %v", err)
	}
	if st.puts != 1 || len(st.leaves) != 1 {
		t.Fatalf("expected one PutLeaf call and one stored leaf, got puts=%d leaves=%d", st.puts, len(st.leaves))
	}
	b := st.leaves["op://infra/kova-rauc-signing"]
	if b == nil {
		t.Fatal("leaf not stored at out ref")
	}
	if b.Name != "kova-rauc-signing" || len(b.ChainPEM) == 0 || len(b.RootPEM) == 0 {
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
	st := newMemStore()
	st.issuers["op://infra/rauc"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(5*365*24*time.Hour), true, true)
	st.issuers["op://infra/tls"] = buildCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(5*365*24*time.Hour), true, true)
	existing := &store.LeafBundle{Name: "old", ChainPEM: []byte("old-chain"), KeyPEM: []byte("old-key"), RootPEM: []byte("old-root")}
	st.leaves["op://infra/existing"] = existing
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
	if len(st.leaves) != 1 || st.leaves["op://infra/existing"] == nil {
		t.Fatalf("store gained or lost items: %d", len(st.leaves))
	}
	got := st.leaves["op://infra/existing"]
	if string(got.ChainPEM) != "old-chain" || string(got.KeyPEM) != "old-key" || string(got.RootPEM) != "old-root" {
		t.Fatal("existing item was modified")
	}
}
