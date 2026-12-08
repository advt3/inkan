package certs

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/advt3/inkan/core/internal/files"
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/store"
)

const defaultLinuxTrustDir = "/usr/local/share/ca-certificates"

// CommandRunner executes an external command for OS trust store installation.
type CommandRunner func(ctx context.Context, name string, args ...string) error

// InitRootCARequest configures Root CA creation in 1Password.
type InitRootCARequest struct {
	CN     string
	OutRef string
	Days   int // 0 uses DefaultRootDays (7300)
}

// IssueIntermediateCARequest configures Intermediate CA creation in 1Password.
type IssueIntermediateCARequest struct {
	IssuerRef string
	CN        string
	EKUs      []string
	OutRef    string
	Days      int // 0 uses DefaultIntermediateDays (1825)
}

// RotateIntermediateCARequest configures Intermediate CA rotation into a new 1Password item.
type RotateIntermediateCARequest struct {
	IssuerRef string
	FromRef   string
	OutRef    string
	Days      int // 0 uses DefaultIntermediateDays (1825)
}

// CAResult summarizes a created Root or Intermediate CA item.
type CAResult struct {
	Serial   string
	Ref      string
	NotAfter time.Time
}

// InitRootCA creates a self-signed EC P-256 Root CA and stores it as a new 1Password item.
func (s *Service) InitRootCA(ctx context.Context, req InitRootCARequest) (*CAResult, error) {
	if s.store == nil {
		return nil, errors.New("store is required")
	}
	if !store.IsOpRef(req.OutRef) {
		return nil, fmt.Errorf("output ref %q must use op:// scheme", req.OutRef)
	}
	days := req.Days
	if days == 0 {
		days = pki.DefaultRootDays
	} else if days < 0 {
		return nil, fmt.Errorf("days must be positive, got %d", req.Days)
	}

	ca, err := pki.InitRootCA(pki.RootCARequest{
		CommonName: req.CN,
		Days:       days,
		Now:        s.now().UTC(),
	})
	if err != nil {
		return nil, err
	}
	return s.storeCA(ctx, req.OutRef, ca)
}

// IssueIntermediateCA creates an EC P-256 pathlen:0 Intermediate CA signed by a Root CA
// and stores it as a new 1Password item.
func (s *Service) IssueIntermediateCA(ctx context.Context, req IssueIntermediateCARequest) (*CAResult, error) {
	if s.store == nil {
		return nil, errors.New("store is required")
	}
	if !store.IsOpRef(req.IssuerRef) {
		return nil, fmt.Errorf("issuer ref %q must use op:// scheme", req.IssuerRef)
	}
	if !store.IsOpRef(req.OutRef) {
		return nil, fmt.Errorf("output ref %q must use op:// scheme", req.OutRef)
	}
	days := req.Days
	if days == 0 {
		days = pki.DefaultIntermediateDays
	} else if days < 0 {
		return nil, fmt.Errorf("days must be positive, got %d", req.Days)
	}
	ekus, err := pki.ParseEKUs(req.EKUs)
	if err != nil {
		return nil, err
	}

	issuer, err := s.store.GetIssuer(ctx, req.IssuerRef)
	if err != nil {
		return nil, fmt.Errorf("load issuer: %w", err)
	}
	ca, err := pki.IssueIntermediateCA(issuer.ChainPEM, issuer.KeyPEM, issuer.Password, pki.IntermediateCARequest{
		CommonName: req.CN,
		EKUs:       ekus,
		Days:       days,
		Now:        s.now().UTC(),
	})
	if err != nil {
		return nil, err
	}
	return s.storeCA(ctx, req.OutRef, ca)
}

// RotateIntermediateCA reads the CN and EKUs from an existing intermediate CA's chain
// and issues a new intermediate CA at OutRef signed by IssuerRef without modifying FromRef.
func (s *Service) RotateIntermediateCA(ctx context.Context, req RotateIntermediateCARequest) (*CAResult, error) {
	if s.store == nil {
		return nil, errors.New("store is required")
	}
	if !store.IsOpRef(req.IssuerRef) {
		return nil, fmt.Errorf("issuer ref %q must use op:// scheme", req.IssuerRef)
	}
	if !store.IsOpRef(req.FromRef) {
		return nil, fmt.Errorf("from ref %q must use op:// scheme", req.FromRef)
	}
	if !store.IsOpRef(req.OutRef) {
		return nil, fmt.Errorf("output ref %q must use op:// scheme", req.OutRef)
	}
	if req.Days < 0 {
		return nil, fmt.Errorf("days must be positive, got %d", req.Days)
	}

	fromChainPEM, err := s.store.GetCAChain(ctx, req.FromRef)
	if err != nil {
		return nil, fmt.Errorf("load source intermediate chain: %w", err)
	}
	chain, err := pki.ParseChainPEM(fromChainPEM)
	if err != nil {
		return nil, fmt.Errorf("parse source intermediate chain: %w", err)
	}
	fromCert := chain[0]
	if !fromCert.IsCA {
		return nil, errors.New("source certificate is not a CA")
	}
	ekus, err := pki.FormatEKUs(fromCert.ExtKeyUsage)
	if err != nil {
		return nil, fmt.Errorf("source intermediate EKUs: %w", err)
	}

	return s.IssueIntermediateCA(ctx, IssueIntermediateCARequest{
		IssuerRef: req.IssuerRef,
		CN:        fromCert.Subject.CommonName,
		EKUs:      ekus,
		OutRef:    req.OutRef,
		Days:      req.Days,
	})
}

// InstallCA installs the Root CA certificate from ref (op:// or local PEM) into the OS trust store.
func (s *Service) InstallCA(ctx context.Context, ref string, runner CommandRunner, trustDir string) error {
	return s.InstallCAForOS(ctx, runtime.GOOS, ref, runner, trustDir)
}

// InstallCAForOS installs the Root CA certificate from ref into the trust store for goos.
func (s *Service) InstallCAForOS(ctx context.Context, goos, ref string, runner CommandRunner, trustDir string) error {
	if s.store == nil {
		return errors.New("store is required")
	}
	if ref == "" {
		return errors.New("CA ref is required")
	}
	if runner == nil {
		runner = defaultCommandRunner
	}

	chainPEM, err := s.store.GetCAChain(ctx, ref)
	if err != nil {
		return fmt.Errorf("load CA chain: %w", err)
	}
	chain, err := pki.ParseChainPEM(chainPEM)
	if err != nil {
		return fmt.Errorf("parse CA chain: %w", err)
	}
	root := chain[len(chain)-1]
	if !root.IsCA || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		return errors.New("chain tail is not a self-signed root CA")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return fmt.Errorf("root CA self-signature invalid: %w", err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})

	switch goos {
	case "darwin":
		tmp, err := os.CreateTemp("", "inkan-root-*.crt")
		if err != nil {
			return fmt.Errorf("create temp root cert: %w", err)
		}
		tmpPath := tmp.Name()
		defer os.Remove(tmpPath)
		if _, err := tmp.Write(rootPEM); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("write temp root cert: %w", err)
		}
		if err := tmp.Close(); err != nil {
			return fmt.Errorf("close temp root cert: %w", err)
		}
		return runner(ctx, "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", tmpPath)
	case "linux":
		if trustDir == "" {
			trustDir = defaultLinuxTrustDir
		}
		cn := root.Subject.CommonName
		if cn == "" || cn == "." || cn == ".." || filepath.Base(cn) != cn || strings.ContainsAny(cn, `/\`) {
			return fmt.Errorf("root CA common name %q is not a safe file name", cn)
		}
		dst := filepath.Join(trustDir, cn+".crt")
		existing, err := os.ReadFile(dst)
		switch {
		case err == nil && bytes.Equal(existing, rootPEM):
			// Identical root certificate already present.
		case err == nil:
			return fmt.Errorf("%w: %s holds a different certificate", store.ErrAlreadyExists, dst)
		case !os.IsNotExist(err):
			return fmt.Errorf("read %s: %w", dst, err)
		default:
			if err := files.WriteFile(dst, rootPEM, 0o644); err != nil {
				return err
			}
		}
		return runner(ctx, "update-ca-certificates")
	default:
		return fmt.Errorf("unsupported OS %q for CA trust installation", goos)
	}
}

func (s *Service) storeCA(ctx context.Context, outRef string, ca *pki.IssuedCA) (*CAResult, error) {
	bundle := store.IssuerBundle{
		ChainPEM: ca.ChainPEM,
		KeyPEM:   ca.KeyPEM,
		Password: ca.Password,
	}
	if err := s.store.PutIssuer(ctx, outRef, bundle); err != nil {
		return nil, fmt.Errorf("store CA: %w", err)
	}
	return &CAResult{
		Serial:   strings.ToLower(ca.Cert.SerialNumber.Text(16)),
		Ref:      outRef,
		NotAfter: ca.Cert.NotAfter.UTC(),
	}, nil
}

func defaultCommandRunner(ctx context.Context, name string, args ...string) error {
	return exec.CommandContext(ctx, name, args...).Run()
}
