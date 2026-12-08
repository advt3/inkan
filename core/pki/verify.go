package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// ParseChainPEM decodes all CERTIFICATE blocks from PEM bytes in order.
func ParseChainPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate #%d: %w", len(certs), err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found in PEM")
	}
	return certs, nil
}

// ValidateIssuer checks that the issuer is currently valid, is a CA with
// KeyUsageCertSign, can issue up to notAfter, and that root is self-signed.
func ValidateIssuer(issuer, root *x509.Certificate, now, notAfter time.Time) error {
	if !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("issuer is not a CA with keyCertSign")
	}
	if now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) {
		return fmt.Errorf("issuer certificate is not valid at %s", now.UTC().Format(time.RFC3339))
	}
	if notAfter.After(issuer.NotAfter) {
		return fmt.Errorf("requested expiry %s exceeds issuer notAfter %s",
			notAfter.UTC().Format(time.RFC3339), issuer.NotAfter.UTC().Format(time.RFC3339))
	}
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		return errors.New("chain tail is not a self-signed root CA")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return fmt.Errorf("root CA self-signature invalid: %w", err)
	}
	return nil
}

// VerifyLeafChain verifies leaf against the intermediate(s) and self-signed root
// in chain for the given extended key usage at time now.
func VerifyLeafChain(leaf *x509.Certificate, chain []*x509.Certificate, eku x509.ExtKeyUsage, now time.Time) error {
	if len(chain) == 0 {
		return errors.New("empty CA chain")
	}
	root := chain[len(chain)-1]
	roots := x509.NewCertPool()
	roots.AddCert(root)

	inters := x509.NewCertPool()
	for _, c := range chain[:len(chain)-1] {
		inters.AddCert(c)
	}

	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{eku},
	})
	return err
}

// HasCACert reports whether the first (leaf) certificate in pemBytes has IsCA set.
func HasCACert(pemBytes []byte) (bool, error) {
	certs, err := ParseChainPEM(pemBytes)
	if err != nil {
		return false, err
	}
	return certs[0].IsCA, nil
}
