package pki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"go.step.sm/crypto/keyutil"
	"go.step.sm/crypto/pemutil"
)

const (
	// DefaultRootDays is the default validity period (20 years) for a Root CA.
	DefaultRootDays = 7300
	// DefaultIntermediateDays is the default validity period (5 years) for an Intermediate CA.
	DefaultIntermediateDays = 1825
	// MaxDays is the longest accepted validity period (100 years).
	MaxDays = 36500
)

var ekuByName = map[string]x509.ExtKeyUsage{
	"serverAuth":  x509.ExtKeyUsageServerAuth,
	"clientAuth":  x509.ExtKeyUsageClientAuth,
	"codeSigning": x509.ExtKeyUsageCodeSigning,
}

var nameByEKU = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageServerAuth:  "serverAuth",
	x509.ExtKeyUsageClientAuth:  "clientAuth",
	x509.ExtKeyUsageCodeSigning: "codeSigning",
}

// RootCARequest configures self-signed Root CA creation.
type RootCARequest struct {
	CommonName string
	Days       int
	Now        time.Time
}

// IntermediateCARequest configures Intermediate CA issuance.
type IntermediateCARequest struct {
	CommonName string
	EKUs       []x509.ExtKeyUsage
	Days       int
	Now        time.Time
}

// IssuedCA holds the generated CA certificate, chain PEM, encrypted PKCS#8 key PEM,
// and generated passphrase.
type IssuedCA struct {
	Cert     *x509.Certificate
	Issuer   *x509.Certificate
	ChainPEM []byte
	KeyPEM   []byte
	Password []byte
}

// ParseEKUs maps EKU names (serverAuth, clientAuth, codeSigning) to x509.ExtKeyUsage values.
func ParseEKUs(names []string) ([]x509.ExtKeyUsage, error) {
	if len(names) == 0 {
		return nil, errors.New("at least one EKU is required")
	}
	seen := make(map[x509.ExtKeyUsage]bool, len(names))
	out := make([]x509.ExtKeyUsage, 0, len(names))
	for _, name := range names {
		eku, ok := ekuByName[name]
		if !ok {
			return nil, fmt.Errorf("unsupported EKU %q (expected serverAuth, clientAuth, or codeSigning)", name)
		}
		if !seen[eku] {
			seen[eku] = true
			out = append(out, eku)
		}
	}
	return out, nil
}

// FormatEKUs converts x509.ExtKeyUsage values back into CLI EKU names.
func FormatEKUs(ekus []x509.ExtKeyUsage) ([]string, error) {
	if len(ekus) == 0 {
		return nil, errors.New("certificate has no EKUs")
	}
	out := make([]string, 0, len(ekus))
	for _, eku := range ekus {
		name, ok := nameByEKU[eku]
		if !ok {
			return nil, fmt.Errorf("unsupported EKU %v", eku)
		}
		out = append(out, name)
	}
	return out, nil
}

// InitRootCA generates an EC P-256 self-signed Root CA and an encrypted PKCS#8 private key.
func InitRootCA(req RootCARequest) (*IssuedCA, error) {
	if strings.TrimSpace(req.CommonName) == "" {
		return nil, errors.New("common name is required")
	}
	if err := checkDays(req.Days); err != nil {
		return nil, err
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	notAfter := now.Add(time.Duration(req.Days) * 24 * time.Hour)

	pub, priv, err := keyutil.GenerateKeyPair("EC", "P-256", 0)
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.New("generated root key does not implement crypto.Signer")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: req.CommonName},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            -1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("sign root certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse signed root: %w", err)
	}
	keyPEM, pass, err := encryptPKCS8Key(priv)
	if err != nil {
		return nil, err
	}
	return &IssuedCA{
		Cert:     cert,
		Issuer:   cert,
		ChainPEM: encodeCertPEM(cert),
		KeyPEM:   keyPEM,
		Password: pass,
	}, nil
}

// IssueIntermediateCA decrypts a Root CA key, validates that the issuer is a
// single-cert self-signed Root CA, and signs a pathlen:0 EC P-256 Intermediate CA.
func IssueIntermediateCA(issuerChainPEM, issuerKeyPEM, password []byte, req IntermediateCARequest) (*IssuedCA, error) {
	if strings.TrimSpace(req.CommonName) == "" {
		return nil, errors.New("common name is required")
	}
	if err := checkDays(req.Days); err != nil {
		return nil, err
	}
	if len(req.EKUs) == 0 {
		return nil, errors.New("at least one EKU is required")
	}

	chain, err := ParseChainPEM(issuerChainPEM)
	if err != nil {
		return nil, fmt.Errorf("parse issuer chain: %w", err)
	}
	if len(chain) != 1 {
		return nil, errors.New("issuer must be a single-certificate self-signed root CA")
	}
	root := chain[0]
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		return nil, errors.New("issuer is not a self-signed root CA")
	}
	if root.MaxPathLenZero || root.MaxPathLen == 0 {
		return nil, errors.New("issuer CA has pathlen:0 and cannot sign intermediate CAs")
	}

	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	notAfter := now.Add(time.Duration(req.Days) * 24 * time.Hour)
	if err := ValidateIssuer(root, root, now, notAfter); err != nil {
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
		return nil, fmt.Errorf("generate intermediate key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: req.CommonName},
		NotBefore:             now,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           req.EKUs,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("sign intermediate certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse signed intermediate: %w", err)
	}
	if err := cert.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("verify intermediate signature: %w", err)
	}

	keyPEM, pass, err := encryptPKCS8Key(priv)
	if err != nil {
		return nil, err
	}
	chainPEM := append(encodeCertPEM(cert), encodeCertPEM(root)...)
	return &IssuedCA{
		Cert:     cert,
		Issuer:   root,
		ChainPEM: chainPEM,
		KeyPEM:   keyPEM,
		Password: pass,
	}, nil
}

// checkDays bounds days so the time.Duration arithmetic cannot overflow.
func checkDays(days int) error {
	if days <= 0 {
		return fmt.Errorf("days must be positive, got %d", days)
	}
	if days > MaxDays {
		return fmt.Errorf("days must be at most %d, got %d", MaxDays, days)
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return serial, nil
}

func encryptPKCS8Key(priv any) (keyPEM, password []byte, err error) {
	rawPass := make([]byte, 32)
	if _, err := rand.Read(rawPass); err != nil {
		return nil, nil, fmt.Errorf("generate key password: %w", err)
	}
	pass := []byte(base64.RawURLEncoding.EncodeToString(rawPass))
	blk, err := pemutil.Serialize(priv, pemutil.WithPKCS8(true), pemutil.WithPassword(pass))
	if err != nil {
		return nil, nil, fmt.Errorf("serialize encrypted CA key: %w", err)
	}
	return pem.EncodeToMemory(blk), pass, nil
}
