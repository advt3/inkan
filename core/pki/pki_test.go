package pki_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/advt3/inkan/core/pki"
	"go.step.sm/crypto/pemutil"
)

func makeTestCA(t *testing.T, eku []x509.ExtKeyUsage, notAfter time.Time, isCA bool) (chainPEM, keyPEM, pass []byte) {
	t.Helper()
	now := time.Now().UTC().Add(-time.Hour)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-root-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour * 3650),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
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
	if isCA {
		ku = x509.KeyUsageCertSign
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-inter-ca"},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              ku,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		MaxPathLenZero:        isCA,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}

	chainPEM = append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...,
	)
	pass = []byte("secret-pass")
	blk, err := pemutil.Serialize(interKey, pemutil.WithPassword(pass))
	if err != nil {
		t.Fatal(err)
	}
	return chainPEM, pem.EncodeToMemory(blk), pass
}

func TestIssueLeafAndVerify(t *testing.T) {
	now := time.Now().UTC()
	chain, key, pass := makeTestCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, now.Add(3650*24*time.Hour), true)

	srv, err := pki.IssueLeaf(chain, key, pass, pki.LeafRequest{
		Purpose:    pki.PurposeServer,
		CommonName: "api.kahua.local",
		SANs:       []string{"api.kahua.local", "10.0.0.5"},
		Days:       30,
		Now:        now,
	})
	if err != nil {
		t.Fatalf("IssueLeaf server failed: %v", err)
	}
	if len(srv.Leaf.DNSNames) != 1 || len(srv.Leaf.IPAddresses) != 1 {
		t.Fatalf("unexpected SAN split: dns=%v ip=%v", srv.Leaf.DNSNames, srv.Leaf.IPAddresses)
	}

	// Wrong purpose intermediate (codeSigning only) must be rejected.
	raucChain, raucKey, raucPass := makeTestCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, now.Add(3650*24*time.Hour), true)
	if _, err := pki.IssueLeaf(raucChain, raucKey, raucPass, pki.LeafRequest{
		Purpose:    pki.PurposeClient,
		CommonName: "dev-1",
		Days:       30,
		Now:        now,
	}); err == nil {
		t.Fatal("expected EKU mismatch error for codeSigning CA")
	}

	// Non-CA intermediate must be rejected.
	nonCAChain, nonCAKey, nonCAPass := makeTestCA(t, nil, now.Add(3650*24*time.Hour), false)
	if _, err := pki.IssueLeaf(nonCAChain, nonCAKey, nonCAPass, pki.LeafRequest{
		Purpose:    pki.PurposeClient,
		CommonName: "dev-1",
		Days:       30,
		Now:        now,
	}); err == nil {
		t.Fatal("expected error for non-CA issuer")
	}
}
