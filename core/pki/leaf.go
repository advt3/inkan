package pki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"go.step.sm/crypto/keyutil"
	"go.step.sm/crypto/pemutil"
)

// Purpose identifies the leaf certificate extended key usage profile.
type Purpose string

const (
	PurposeServer Purpose = "server"
	PurposeClient Purpose = "client"
	// PurposeCodeSigning issues a leaf with only the codeSigning EKU and no SANs.
	PurposeCodeSigning Purpose = "codesigning"

	DefaultServerDays      = 825
	DefaultCodeSigningDays = 825
	DefaultClientDays      = 5 * 365
)

// LeafRequest configures leaf certificate issuance.
type LeafRequest struct {
	Purpose    Purpose
	CommonName string
	SANs       []string
	Days       int
	Now        time.Time
}

// IssuedLeaf holds the generated leaf certificate, chain, key, and root PEMs.
type IssuedLeaf struct {
	Leaf     *x509.Certificate
	Issuer   *x509.Certificate
	Root     *x509.Certificate
	ChainPEM []byte // leaf + intermediate(s)
	KeyPEM   []byte // unencrypted EC P-256 private key
	RootPEM  []byte // self-signed root CA
}

// IssueLeaf decrypts the issuer key, validates the issuer chain and constraints,
// generates an EC P-256 keypair, signs the leaf, and verifies the resulting chain.
func IssueLeaf(issuerChainPEM, issuerKeyPEM, password []byte, req LeafRequest) (*IssuedLeaf, error) {
	eku, err := purposeToEKU(req.Purpose)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.CommonName) == "" {
		return nil, errors.New("common name is required")
	}
	if req.Purpose == PurposeServer && len(req.SANs) == 0 {
		return nil, errors.New("at least one SAN is required for server certificate")
	}
	if req.Purpose != PurposeServer && len(req.SANs) > 0 {
		return nil, fmt.Errorf("SANs are not allowed for %s certificate", req.Purpose)
	}
	if err := checkDays(req.Days); err != nil {
		return nil, err
	}
	dnsNames, ips, err := parseSANs(req.SANs)
	if err != nil {
		return nil, err
	}

	chain, err := ParseChainPEM(issuerChainPEM)
	if err != nil {
		return nil, fmt.Errorf("parse issuer chain: %w", err)
	}
	if len(chain) < 2 {
		return nil, errors.New("issuer chain must contain intermediate and root certificates")
	}
	issuer := chain[0]
	root := chain[len(chain)-1]
	if bytes.Equal(issuer.RawSubject, issuer.RawIssuer) {
		return nil, errors.New("issuer must be an intermediate CA, not a self-signed certificate")
	}

	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	notAfter := now.Add(time.Duration(req.Days) * 24 * time.Hour)
	if err := ValidateIssuer(issuer, root, now, notAfter); err != nil {
		return nil, err
	}

	if err := requireEncryptedKey(issuerKeyPEM, password); err != nil {
		return nil, err
	}
	rawKey, err := pemutil.ParseKey(issuerKeyPEM, pemutil.WithPassword(password))
	if err != nil {
		return nil, fmt.Errorf("decrypt issuer key: %w", err)
	}
	signer, ok := rawKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("issuer key does not implement crypto.Signer")
	}

	pub, priv, err := keyutil.GenerateKeyPair("EC", "P-256", 0)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: req.CommonName},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	tmpl.DNSNames, tmpl.IPAddresses = dnsNames, ips

	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse signed leaf: %w", err)
	}

	if err := VerifyLeafChain(leaf, chain, eku, now); err != nil {
		return nil, fmt.Errorf("verify issued leaf: %w", err)
	}

	keyBlock, err := pemutil.Serialize(priv)
	if err != nil {
		return nil, fmt.Errorf("serialize leaf key: %w", err)
	}

	var chainPEM []byte
	chainPEM = append(chainPEM, encodeCertPEM(leaf)...)
	for _, inter := range chain[:len(chain)-1] {
		chainPEM = append(chainPEM, encodeCertPEM(inter)...)
	}

	return &IssuedLeaf{
		Leaf:     leaf,
		Issuer:   issuer,
		Root:     root,
		ChainPEM: chainPEM,
		KeyPEM:   pem.EncodeToMemory(keyBlock),
		RootPEM:  encodeCertPEM(root),
	}, nil
}

// requireEncryptedKey enforces the CA item layout: the issuer key must be an
// encrypted PEM and a password must be present.
func requireEncryptedKey(keyPEM, password []byte) error {
	if len(password) == 0 {
		return errors.New("issuer key password is required")
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return errors.New("issuer key is not PEM")
	}
	if block.Type != "ENCRYPTED PRIVATE KEY" && !strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
		return errors.New("issuer key must be an encrypted PEM")
	}
	return nil
}

func purposeToEKU(p Purpose) (x509.ExtKeyUsage, error) {
	switch p {
	case PurposeServer:
		return x509.ExtKeyUsageServerAuth, nil
	case PurposeClient:
		return x509.ExtKeyUsageClientAuth, nil
	case PurposeCodeSigning:
		return x509.ExtKeyUsageCodeSigning, nil
	default:
		return 0, fmt.Errorf("unsupported purpose %q", p)
	}
}

func encodeCertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
