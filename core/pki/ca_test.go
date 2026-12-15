package pki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/advt3/inkan/core/pki"
	"go.step.sm/crypto/pemutil"
)

func TestInitRootAndIssueIntermediatePKI(t *testing.T) {
	now := time.Now().UTC()
	root, err := pki.InitRootCA(pki.RootCARequest{
		CommonName: "example-root-ca",
		Days:       pki.DefaultRootDays,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("InitRootCA failed: %v", err)
	}
	if !root.Cert.IsCA || root.Cert.MaxPathLen != -1 || root.Cert.MaxPathLenZero {
		t.Fatalf("unexpected root constraints: isCA=%v maxPathLen=%d zero=%v",
			root.Cert.IsCA, root.Cert.MaxPathLen, root.Cert.MaxPathLenZero)
	}
	if err := root.Cert.CheckSignatureFrom(root.Cert); err != nil {
		t.Fatalf("root is not self-signed: %v", err)
	}
	blk, _ := pem.Decode(root.KeyPEM)
	if blk == nil || blk.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("expected ENCRYPTED PRIVATE KEY PEM, got %v", blk)
	}
	if len(root.Password) == 0 {
		t.Fatal("expected non-empty generated password")
	}

	ekus, err := pki.ParseEKUs([]string{"serverAuth", "clientAuth"})
	if err != nil {
		t.Fatalf("ParseEKUs failed: %v", err)
	}
	inter, err := pki.IssueIntermediateCA(root.ChainPEM, root.KeyPEM, root.Password, pki.IntermediateCARequest{
		CommonName: "example-tls-ca",
		EKUs:       ekus,
		Days:       pki.DefaultIntermediateDays,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("IssueIntermediateCA failed: %v", err)
	}
	if !inter.Cert.IsCA || !inter.Cert.MaxPathLenZero || inter.Cert.MaxPathLen != 0 {
		t.Fatalf("unexpected intermediate constraints: isCA=%v maxPathLen=%d zero=%v",
			inter.Cert.IsCA, inter.Cert.MaxPathLen, inter.Cert.MaxPathLenZero)
	}
	certs, err := pki.ParseChainPEM(inter.ChainPEM)
	if err != nil || len(certs) != 2 {
		t.Fatalf("expected 2-cert intermediate chain, got %d (err=%v)", len(certs), err)
	}

	// Issuing an intermediate from a pathlen:0 intermediate must fail.
	if _, err := pki.IssueIntermediateCA(inter.ChainPEM, inter.KeyPEM, inter.Password, pki.IntermediateCARequest{
		CommonName: "nested-ca",
		EKUs:       ekus,
		Days:       365,
		Now:        now,
	}); err == nil {
		t.Fatal("expected error issuing intermediate from another intermediate")
	}

	// Expiry past root NotAfter must fail.
	if _, err := pki.IssueIntermediateCA(root.ChainPEM, root.KeyPEM, root.Password, pki.IntermediateCARequest{
		CommonName: "too-long",
		EKUs:       ekus,
		Days:       pki.DefaultRootDays + 1,
		Now:        now,
	}); err == nil {
		t.Fatal("expected error when intermediate expiry exceeds root NotAfter")
	}

	// Unencrypted key must fail.
	plainKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plainBlk, err := pemutil.Serialize(plainKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.IssueIntermediateCA(root.ChainPEM, pem.EncodeToMemory(plainBlk), []byte("pw"), pki.IntermediateCARequest{
		CommonName: "bad-key",
		EKUs:       []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Days:       365,
		Now:        now,
	}); err == nil {
		t.Fatal("expected error for unencrypted issuer key")
	}
}

func TestParseAndFormatEKUs(t *testing.T) {
	if _, err := pki.ParseEKUs(nil); err == nil {
		t.Fatal("expected error for empty EKUs")
	}
	if _, err := pki.ParseEKUs([]string{"emailProtection"}); err == nil {
		t.Fatal("expected error for unknown EKU")
	}
	ekus, err := pki.ParseEKUs([]string{"serverAuth", "codeSigning", "serverAuth"})
	if err != nil || len(ekus) != 2 {
		t.Fatalf("unexpected ParseEKUs result: %v, err=%v", ekus, err)
	}
	names, err := pki.FormatEKUs(ekus)
	if err != nil || len(names) != 2 || names[0] != "serverAuth" || names[1] != "codeSigning" {
		t.Fatalf("unexpected FormatEKUs result: %v, err=%v", names, err)
	}
}
