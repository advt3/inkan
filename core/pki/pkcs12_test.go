package pki_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/advt3/inkan/core/pki"
	"go.step.sm/crypto/pemutil"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestEncodePKCS12RoundTrip(t *testing.T) {
	chainPEM, keyPEM, pass := makeTestCA(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, time.Now().UTC().Add(365*24*time.Hour), true)
	issued, err := pki.IssueLeaf(chainPEM, keyPEM, pass, pki.LeafRequest{
		Purpose:    pki.PurposeServer,
		CommonName: "api.example.com",
		SANs:       []string{"api.example.com"},
		Days:       30,
	})
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}

	const password = "correct-horse-battery-staple"

	// Keystore round-trip.
	ksBytes, err := pki.EncodePKCS12Keystore(issued.ChainPEM, issued.KeyPEM, password)
	if err != nil {
		t.Fatalf("EncodePKCS12Keystore: %v", err)
	}
	decKey, decLeaf, decCAs, err := pkcs12.DecodeChain(ksBytes, password)
	if err != nil {
		t.Fatalf("DecodeChain: %v", err)
	}
	ecKey, ok := decKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", decKey)
	}
	if !ecKey.PublicKey.Equal(issued.Leaf.PublicKey) {
		t.Fatal("decoded private key does not match leaf public key")
	}
	if !bytes.Equal(decLeaf.Raw, issued.Leaf.Raw) {
		t.Fatal("decoded leaf certificate mismatch")
	}
	if len(decCAs) != 1 || !bytes.Equal(decCAs[0].Raw, issued.Issuer.Raw) {
		t.Fatalf("decoded CA chain mismatch: got %d certs", len(decCAs))
	}
	if _, _, _, err := pkcs12.DecodeChain(ksBytes, "wrong-password"); err == nil {
		t.Fatal("expected DecodeChain to fail with wrong password")
	}

	// Truststore round-trip from CA chain (intermediate + root).
	tsBytes, err := pki.EncodePKCS12Truststore(chainPEM, password)
	if err != nil {
		t.Fatalf("EncodePKCS12Truststore: %v", err)
	}
	tsCerts, err := pkcs12.DecodeTrustStore(tsBytes, password)
	if err != nil {
		t.Fatalf("DecodeTrustStore: %v", err)
	}
	if len(tsCerts) != 2 {
		t.Fatalf("expected 2 CA certs in truststore, got %d", len(tsCerts))
	}
	if !bytes.Equal(tsCerts[0].Raw, issued.Issuer.Raw) || !bytes.Equal(tsCerts[1].Raw, issued.Root.Raw) {
		t.Fatal("decoded truststore certs mismatch")
	}
	if _, err := pkcs12.DecodeTrustStore(tsBytes, "wrong-password"); err == nil {
		t.Fatal("expected DecodeTrustStore to fail with wrong password")
	}

	// Truststore ignores non-CA leaf certs when given leaf + CA chain.
	fullChain := append(append([]byte(nil), issued.ChainPEM...), issued.RootPEM...)
	tsFiltered, err := pki.EncodePKCS12Truststore(fullChain, password)
	if err != nil {
		t.Fatalf("EncodePKCS12Truststore(fullChain): %v", err)
	}
	filteredCerts, err := pkcs12.DecodeTrustStore(tsFiltered, password)
	if err != nil {
		t.Fatalf("DecodeTrustStore(fullChain): %v", err)
	}
	if len(filteredCerts) != 2 {
		t.Fatalf("expected 2 CA certs (no leaf), got %d", len(filteredCerts))
	}
	for _, c := range filteredCerts {
		if !c.IsCA {
			t.Fatalf("non-CA cert %q included in truststore", c.Subject.CommonName)
		}
	}

	// Error cases.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherBlock, err := pemutil.Serialize(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherKeyPEM := pem.EncodeToMemory(otherBlock)
	leafOnlyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Leaf.Raw})

	if _, err := pki.EncodePKCS12Keystore(issued.ChainPEM, issued.KeyPEM, ""); err == nil {
		t.Fatal("expected error for empty keystore password")
	}
	if _, err := pki.EncodePKCS12Keystore([]byte("not pem"), issued.KeyPEM, password); err == nil {
		t.Fatal("expected error for malformed chain PEM")
	}
	if _, err := pki.EncodePKCS12Keystore(issued.ChainPEM, []byte("not pem"), password); err == nil {
		t.Fatal("expected error for malformed key PEM")
	}
	if _, err := pki.EncodePKCS12Keystore(issued.ChainPEM, otherKeyPEM, password); err == nil {
		t.Fatal("expected error for mismatched key")
	}
	if _, err := pki.EncodePKCS12Truststore(chainPEM, ""); err == nil {
		t.Fatal("expected error for empty truststore password")
	}
	if _, err := pki.EncodePKCS12Truststore([]byte("not pem"), password); err == nil {
		t.Fatal("expected error for malformed CA PEM")
	}
	if _, err := pki.EncodePKCS12Truststore(leafOnlyPEM, password); err == nil {
		t.Fatal("expected error for empty CA set")
	}
}
