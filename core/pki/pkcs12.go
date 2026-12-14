package pki

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"go.step.sm/crypto/pemutil"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// EncodePKCS12Keystore encodes a leaf certificate chain and matching private key
// into a password-protected PKCS12 archive using pkcs12.Modern2023.
func EncodePKCS12Keystore(chainPEM, keyPEM []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("pkcs12 password is required")
	}
	chain, err := ParseChainPEM(chainPEM)
	if err != nil {
		return nil, fmt.Errorf("parse certificate chain: %w", err)
	}
	leaf := chain[0]
	caCerts := chain[1:]

	rawKey, err := pemutil.ParseKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := rawKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key does not implement crypto.Signer")
	}
	eq, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(leaf.PublicKey) {
		return nil, errors.New("private key does not match leaf certificate")
	}

	p12, err := pkcs12.Modern2023.Encode(rawKey, leaf, caCerts, password)
	if err != nil {
		return nil, fmt.Errorf("encode pkcs12 keystore: %w", err)
	}
	return p12, nil
}

// EncodePKCS12Truststore encodes all CA certificates in caPEM into a
// password-protected PKCS12 truststore using pkcs12.Modern2023.
func EncodePKCS12Truststore(caPEM []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("pkcs12 password is required")
	}
	certs, err := ParseChainPEM(caPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificates: %w", err)
	}
	var caCerts []*x509.Certificate
	for _, c := range certs {
		if c.IsCA {
			caCerts = append(caCerts, c)
		}
	}
	if len(caCerts) == 0 {
		return nil, errors.New("no CA certificates found in PEM")
	}

	p12, err := pkcs12.Modern2023.EncodeTrustStore(caCerts, password)
	if err != nil {
		return nil, fmt.Errorf("encode pkcs12 truststore: %w", err)
	}
	return p12, nil
}
