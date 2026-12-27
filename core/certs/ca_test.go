package certs_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/advt3/inkan/core/certs"
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/store"
	"github.com/advt3/inkan/internal/opfake"
	"go.step.sm/crypto/pemutil"
)

func TestInitRootAndIssueIntermediate(t *testing.T) {
	ctx := context.Background()
	st := opfake.New().Router()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	svc := certs.NewService(st, nil, func() time.Time { return now })

	rootRef := "op://infra/example-root-ca"
	rootRes, err := svc.InitRootCA(ctx, certs.InitRootCARequest{
		CN:     "example-root-ca",
		OutRef: rootRef,
	})
	if err != nil {
		t.Fatalf("InitRootCA failed: %v", err)
	}
	if rootRes.Serial == "" || rootRes.Ref != rootRef {
		t.Fatalf("unexpected root result: %+v", rootRes)
	}
	if got := rootRes.NotAfter.Sub(now); got != time.Duration(pki.DefaultRootDays)*24*time.Hour {
		t.Fatalf("expected root default %d days, got %v", pki.DefaultRootDays, got)
	}

	rootBundle, err := st.GetIssuer(ctx, rootRef)
	if err != nil {
		t.Fatalf("root item missing: %v", err)
	}
	rootChain, err := pki.ParseChainPEM(rootBundle.ChainPEM)
	if err != nil || len(rootChain) != 1 {
		t.Fatalf("expected 1-cert root chain, got %d (err=%v)", len(rootChain), err)
	}
	if !rootChain[0].IsCA || rootChain[0].MaxPathLen != -1 || rootChain[0].MaxPathLenZero {
		t.Fatalf("unexpected root CA constraints: isCA=%v maxPathLen=%d zero=%v",
			rootChain[0].IsCA, rootChain[0].MaxPathLen, rootChain[0].MaxPathLenZero)
	}
	if err := rootChain[0].CheckSignatureFrom(rootChain[0]); err != nil {
		t.Fatalf("root not self-signed: %v", err)
	}
	assertEncryptedPKCS8(t, rootBundle.KeyPEM, rootBundle.Password)

	interRef := "op://infra/example-tls-ca"
	interRes, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef,
		CN:        "example-tls-ca",
		EKUs:      []string{"serverAuth", "clientAuth"},
		OutRef:    interRef,
	})
	if err != nil {
		t.Fatalf("IssueIntermediateCA failed: %v", err)
	}
	if got := interRes.NotAfter.Sub(now); got != time.Duration(pki.DefaultIntermediateDays)*24*time.Hour {
		t.Fatalf("expected intermediate default %d days, got %v", pki.DefaultIntermediateDays, got)
	}

	interBundle, err := st.GetIssuer(ctx, interRef)
	if err != nil {
		t.Fatalf("intermediate item missing: %v", err)
	}
	interChain, err := pki.ParseChainPEM(interBundle.ChainPEM)
	if err != nil || len(interChain) != 2 {
		t.Fatalf("expected 2-cert intermediate chain, got %d (err=%v)", len(interChain), err)
	}
	if !interChain[0].IsCA || interChain[0].MaxPathLen != 0 || !interChain[0].MaxPathLenZero {
		t.Fatalf("unexpected intermediate constraints: isCA=%v maxPathLen=%d zero=%v",
			interChain[0].IsCA, interChain[0].MaxPathLen, interChain[0].MaxPathLenZero)
	}
	if len(interChain[0].ExtKeyUsage) != 2 {
		t.Fatalf("expected 2 EKUs, got %v", interChain[0].ExtKeyUsage)
	}
	assertEncryptedPKCS8(t, interBundle.KeyPEM, interBundle.Password)

	// IssueServer and IssueClient must sign valid leaves from this intermediate.
	if _, err := svc.IssueServer(ctx, certs.IssueServerRequest{
		IssuerRef: interRef,
		CN:        "api.example.test",
		SANs:      []string{"api.example.test"},
		OutRef:    "op://infra/api-tls",
		Days:      30,
	}); err != nil {
		t.Fatalf("IssueServer failed: %v", err)
	}
	if _, err := svc.IssueClient(ctx, certs.IssueClientRequest{
		IssuerRef: interRef,
		CN:        "dev-1",
		OutRef:    "op://infra/dev-1",
		Days:      30,
	}); err != nil {
		t.Fatalf("IssueClient failed: %v", err)
	}
}

func TestRotateIntermediateCA(t *testing.T) {
	ctx := context.Background()
	st := opfake.New().Router()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	svc := certs.NewService(st, nil, func() time.Time { return now })

	rootRef := "op://infra/root"
	if _, err := svc.InitRootCA(ctx, certs.InitRootCARequest{CN: "example-root", OutRef: rootRef}); err != nil {
		t.Fatal(err)
	}
	fromRef := "op://infra/mqtt-v1"
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef,
		CN:        "example-mqtt-ca",
		EKUs:      []string{"clientAuth"},
		OutRef:    fromRef,
	}); err != nil {
		t.Fatal(err)
	}

	origFrom := getIssuer(t, st, fromRef)
	outRef := "op://infra/mqtt-v2"
	res, err := svc.RotateIntermediateCA(ctx, certs.RotateIntermediateCARequest{
		IssuerRef: rootRef,
		FromRef:   fromRef,
		OutRef:    outRef,
	})
	if err != nil {
		t.Fatalf("RotateIntermediateCA failed: %v", err)
	}
	if res.Ref != outRef {
		t.Fatalf("unexpected ref: %s", res.Ref)
	}

	// --from item must remain unchanged.
	gotFrom := getIssuer(t, st, fromRef)
	if !bytes.Equal(gotFrom.ChainPEM, origFrom.ChainPEM) ||
		!bytes.Equal(gotFrom.KeyPEM, origFrom.KeyPEM) ||
		!bytes.Equal(gotFrom.Password, origFrom.Password) {
		t.Fatal("--from item was modified during rotation")
	}

	newBundle := getIssuer(t, st, outRef)
	if bytes.Equal(newBundle.KeyPEM, origFrom.KeyPEM) {
		t.Fatal("rotated intermediate reused old key")
	}
	newChain, err := pki.ParseChainPEM(newBundle.ChainPEM)
	if err != nil || len(newChain) != 2 {
		t.Fatalf("unexpected rotated chain: len=%d err=%v", len(newChain), err)
	}
	if newChain[0].Subject.CommonName != "example-mqtt-ca" {
		t.Fatalf("expected CN example-mqtt-ca, got %s", newChain[0].Subject.CommonName)
	}
	if len(newChain[0].ExtKeyUsage) != 1 || newChain[0].ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("expected clientAuth EKU, got %v", newChain[0].ExtKeyUsage)
	}
	rootChain, _ := pki.ParseChainPEM(getIssuer(t, st, rootRef).ChainPEM)
	if err := newChain[0].CheckSignatureFrom(rootChain[0]); err != nil {
		t.Fatalf("rotated intermediate not signed by root: %v", err)
	}
}

func getIssuer(t *testing.T, st *store.Router, ref string) *store.IssuerBundle {
	t.Helper()
	b, err := st.GetIssuer(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type chainOnlyStore struct {
	*store.Router
}

func (c *chainOnlyStore) GetIssuer(context.Context, string) (*store.IssuerBundle, error) {
	return nil, errors.New("GetIssuer must not be called by InstallCA")
}

func TestInstallCATrustStore(t *testing.T) {
	ctx := context.Background()
	fake := opfake.New()
	mem := fake.Router()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	setupSvc := certs.NewService(mem, nil, func() time.Time { return now })

	rootRef := "op://infra/root"
	if _, err := setupSvc.InitRootCA(ctx, certs.InitRootCARequest{CN: "example-root", OutRef: rootRef}); err != nil {
		t.Fatal(err)
	}
	interRef := "op://infra/inter"
	if _, err := setupSvc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef,
		CN:        "example-inter",
		EKUs:      []string{"serverAuth"},
		OutRef:    interRef,
	}); err != nil {
		t.Fatal(err)
	}
	// Strip key and password and wrap in chainOnlyStore to prove InstallCA only reads the chain.
	rootPEM := getIssuer(t, mem, rootRef).ChainPEM
	inter := fake.Item("infra", "inter")
	inter.Files, inter.Fields = inter.Files[:1], nil // PutIssuer writes the chain file first
	svc := certs.NewService(&chainOnlyStore{mem}, nil, func() time.Time { return now })

	// Darwin: invokes security add-trusted-cert with temp file, then removes temp file.
	var darwinCmd string
	var darwinArgs []string
	var tmpExistedDuringRun bool
	var tmpBytes []byte
	err := svc.InstallCAForOS(ctx, "darwin", interRef, func(_ context.Context, name string, args ...string) error {
		darwinCmd = name
		darwinArgs = append([]string(nil), args...)
		data, readErr := os.ReadFile(args[len(args)-1])
		tmpExistedDuringRun = readErr == nil
		tmpBytes = data
		return nil
	}, "")
	if err != nil {
		t.Fatalf("InstallCAForOS(darwin) failed: %v", err)
	}
	if darwinCmd != "security" || len(darwinArgs) != 7 ||
		darwinArgs[0] != "add-trusted-cert" || darwinArgs[1] != "-d" ||
		darwinArgs[2] != "-r" || darwinArgs[3] != "trustRoot" ||
		darwinArgs[4] != "-k" || darwinArgs[5] != "/Library/Keychains/System.keychain" {
		t.Fatalf("unexpected darwin command: %s %v", darwinCmd, darwinArgs)
	}
	if !tmpExistedDuringRun || !bytes.Equal(tmpBytes, rootPEM) {
		t.Fatal("darwin temp file did not contain root PEM during command run")
	}
	// Verify tmp file (last arg) was removed.
	if _, err := os.Stat(darwinArgs[len(darwinArgs)-1]); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s to be removed", darwinArgs[len(darwinArgs)-1])
	}

	// Linux: writes <trust-dir>/<root-cn>.crt (0644) then runs update-ca-certificates.
	trustDir := t.TempDir()
	var linuxCmd string
	var crtExistedDuringRun bool
	err = svc.InstallCAForOS(ctx, "linux", interRef, func(_ context.Context, name string, _ ...string) error {
		linuxCmd = name
		_, statErr := os.Stat(filepath.Join(trustDir, "example-root.crt"))
		crtExistedDuringRun = statErr == nil
		return nil
	}, trustDir)
	if err != nil {
		t.Fatalf("InstallCAForOS(linux) failed: %v", err)
	}
	if linuxCmd != "update-ca-certificates" || !crtExistedDuringRun {
		t.Fatalf("unexpected linux execution: cmd=%s crtExisted=%v", linuxCmd, crtExistedDuringRun)
	}
	crtPath := filepath.Join(trustDir, "example-root.crt")
	info, err := os.Stat(crtPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("expected mode 0644, got %o", info.Mode().Perm())
	}
	got, err := os.ReadFile(crtPath)
	if err != nil || !bytes.Equal(got, rootPEM) {
		t.Fatalf("trust file content mismatch: err=%v", err)
	}
}

func TestCAErrorsPreserveState(t *testing.T) {
	ctx := context.Background()
	fake := opfake.New()
	st := fake.Router()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	svc := certs.NewService(st, nil, func() time.Time { return now })

	rootRef := "op://infra/root"
	if _, err := svc.InitRootCA(ctx, certs.InitRootCARequest{CN: "example-root", OutRef: rootRef}); err != nil {
		t.Fatal(err)
	}
	interRef := "op://infra/inter"
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef,
		CN:        "example-inter",
		EKUs:      []string{"serverAuth"},
		OutRef:    interRef,
	}); err != nil {
		t.Fatal(err)
	}

	// Seed edge-case bad issuers.
	emptyPassRef := "op://infra/empty-pass"
	root := getIssuer(t, st, rootRef)
	seedIssuer(t, st, emptyPassRef, &store.IssuerBundle{ChainPEM: root.ChainPEM, KeyPEM: root.KeyPEM, Password: []byte("pw")})
	fake.Item("infra", "empty-pass").Fields[0].Value = ""
	plainKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plainBlk, err := pemutil.Serialize(plainKey)
	if err != nil {
		t.Fatal(err)
	}
	unencRef := "op://infra/unenc"
	seedIssuer(t, st, unencRef, &store.IssuerBundle{ChainPEM: root.ChainPEM, KeyPEM: pem.EncodeToMemory(plainBlk), Password: []byte("pw")})

	initialCount := fake.Len()

	// Non-op:// refs
	if _, err := svc.InitRootCA(ctx, certs.InitRootCARequest{CN: "r", OutRef: "/tmp/root"}); err == nil {
		t.Fatal("expected error for non-op:// OutRef")
	}
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: "/tmp/root", CN: "i", EKUs: []string{"serverAuth"}, OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error for non-op:// IssuerRef")
	}
	if _, err := svc.RotateIntermediateCA(ctx, certs.RotateIntermediateCARequest{
		IssuerRef: rootRef, FromRef: "/tmp/from", OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error for non-op:// FromRef")
	}

	// --days <= 0
	if _, err := svc.InitRootCA(ctx, certs.InitRootCARequest{CN: "r", OutRef: "op://infra/x", Days: -1}); err == nil {
		t.Fatal("expected error for negative days")
	}

	// Intermediate NotAfter past Root's NotAfter
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef, CN: "i", EKUs: []string{"serverAuth"}, OutRef: "op://infra/x", Days: pki.DefaultRootDays + 1,
	}); err == nil {
		t.Fatal("expected error when intermediate expiry exceeds root")
	}

	// Empty or unknown EKU
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef, CN: "i", EKUs: nil, OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error for empty EKU")
	}
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: rootRef, CN: "i", EKUs: []string{"bogus"}, OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error for unknown EKU")
	}

	// Issuer that is not a self-signed root (e.g. pathlen:0 intermediate)
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: interRef, CN: "i2", EKUs: []string{"serverAuth"}, OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error using intermediate as CA issuer")
	}

	// Existing --out item
	if _, err := svc.InitRootCA(ctx, certs.InitRootCARequest{CN: "r", OutRef: rootRef}); err == nil {
		t.Fatal("expected error overwriting existing root item")
	}

	// Empty password or unencrypted key
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: emptyPassRef, CN: "i", EKUs: []string{"serverAuth"}, OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := svc.IssueIntermediateCA(ctx, certs.IssueIntermediateCARequest{
		IssuerRef: unencRef, CN: "i", EKUs: []string{"serverAuth"}, OutRef: "op://infra/x",
	}); err == nil {
		t.Fatal("expected error for unencrypted key")
	}

	if fake.Len() != initialCount {
		t.Fatalf("store was mutated on error: had %d items, now %d", initialCount, fake.Len())
	}

	// Linux trust file exists with different content: no overwrite and no command run.
	trustDir := t.TempDir()
	conflictPath := filepath.Join(trustDir, "example-root.crt")
	if err := os.WriteFile(conflictPath, []byte("other-cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdCalled := false
	err = svc.InstallCAForOS(ctx, "linux", rootRef, func(context.Context, string, ...string) error {
		cmdCalled = true
		return nil
	}, trustDir)
	if err == nil {
		t.Fatal("expected error when linux trust file exists with different content")
	}
	if cmdCalled {
		t.Fatal("command runner was called despite trust file conflict")
	}
	got, _ := os.ReadFile(conflictPath)
	if string(got) != "other-cert" {
		t.Fatal("existing trust file was modified on conflict")
	}
}

func assertEncryptedPKCS8(t *testing.T, keyPEM, pass []byte) {
	t.Helper()
	blk, _ := pem.Decode(keyPEM)
	if blk == nil || blk.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("expected ENCRYPTED PRIVATE KEY, got %v", blk)
	}
	if len(pass) == 0 {
		t.Fatal("expected non-empty password")
	}
	if _, err := pemutil.ParseKey(keyPEM, pemutil.WithPassword(pass)); err != nil {
		t.Fatalf("failed to decrypt PKCS#8 key with generated password: %v", err)
	}
}
