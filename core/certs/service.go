package certs

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/advt3/inkan/core/audit"
	"github.com/advt3/inkan/core/internal/files"
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/store"
)

// Service orchestrates leaf certificate issuance, fetching, and status checks.
type Service struct {
	store store.Store
	audit audit.Sink
	now   func() time.Time
}

// NewService constructs a Service. If now is nil, time.Now().UTC is used.
func NewService(st store.Store, sink audit.Sink, now func() time.Time) *Service {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		store: st,
		audit: sink,
		now:   now,
	}
}

// IssueServerRequest configures serverAuth leaf issuance.
type IssueServerRequest struct {
	IssuerRef string
	CN        string
	SANs      []string
	OutRef    string
	Days      int // 0 uses DefaultServerDays (825)
	Force     bool
}

// IssueClientRequest configures clientAuth leaf issuance.
type IssueClientRequest struct {
	IssuerRef string
	CN        string
	OutRef    string
	Days      int // 0 uses DefaultClientDays (5y)
	Force     bool
}

// IssueCodeSigningRequest configures codeSigning leaf issuance into 1Password.
type IssueCodeSigningRequest struct {
	IssuerRef string
	CN        string
	OutRef    string
	Days      int // 0 uses DefaultCodeSigningDays (825)
}

// IssueResult summarizes an issued leaf certificate.
type IssueResult struct {
	Serial       string
	IssuerSerial string
	NotAfter     time.Time
}

// FetchRequest configures fetching a leaf bundle from 1Password to a directory.
type FetchRequest struct {
	Ref      string
	OutDir   string
	Force    bool
	Format   string // "pem" (default) or "pkcs12"
	Password string // required when Format is "pkcs12"
}

// TruststoreRequest configures exporting a CA chain to a PKCS12 truststore.
type TruststoreRequest struct {
	Ref      string
	OutPath  string
	Password string
	Force    bool
}

// StatusResult summarizes a leaf certificate's metadata and validity.
type StatusResult struct {
	Subject  string
	SANs     []string
	Serial   string
	NotAfter time.Time
	DaysLeft int
}

// IssueServer issues an EC P-256 serverAuth leaf certificate and stores it.
func (s *Service) IssueServer(ctx context.Context, req IssueServerRequest) (*IssueResult, error) {
	days := req.Days
	if days == 0 {
		days = pki.DefaultServerDays
	} else if days < 0 {
		return nil, fmt.Errorf("days must be positive, got %d", req.Days)
	}
	return s.issue(ctx, req.IssuerRef, req.OutRef, req.Force, pki.LeafRequest{
		Purpose:    pki.PurposeServer,
		CommonName: req.CN,
		SANs:       req.SANs,
		Days:       days,
		Now:        s.now().UTC(),
	})
}

// IssueClient issues an EC P-256 clientAuth leaf certificate, stores it, and appends an audit row.
func (s *Service) IssueClient(ctx context.Context, req IssueClientRequest) (*IssueResult, error) {
	days := req.Days
	if days == 0 {
		days = pki.DefaultClientDays
	} else if days < 0 {
		return nil, fmt.Errorf("days must be positive, got %d", req.Days)
	}
	return s.issue(ctx, req.IssuerRef, req.OutRef, req.Force, pki.LeafRequest{
		Purpose:    pki.PurposeClient,
		CommonName: req.CN,
		Days:       days,
		Now:        s.now().UTC(),
	})
}

// IssueCodeSigning issues an EC P-256 codeSigning leaf certificate into an
// op:// item. It never overwrites an existing item.
func (s *Service) IssueCodeSigning(ctx context.Context, req IssueCodeSigningRequest) (*IssueResult, error) {
	if !store.IsOpRef(req.OutRef) {
		return nil, fmt.Errorf("output ref %q must use op:// scheme", req.OutRef)
	}
	days := req.Days
	if days == 0 {
		days = pki.DefaultCodeSigningDays
	} else if days < 0 {
		return nil, fmt.Errorf("days must be positive, got %d", req.Days)
	}
	return s.issue(ctx, req.IssuerRef, req.OutRef, false, pki.LeafRequest{
		Purpose:    pki.PurposeCodeSigning,
		CommonName: req.CN,
		Days:       days,
		Now:        s.now().UTC(),
	})
}

func (s *Service) issue(ctx context.Context, issuerRef, outRef string, force bool, leafReq pki.LeafRequest) (*IssueResult, error) {
	if s.store == nil {
		return nil, errors.New("store is required")
	}
	if !store.IsOpRef(issuerRef) {
		return nil, fmt.Errorf("issuer ref %q must use op:// scheme", issuerRef)
	}
	if outRef == "" {
		return nil, errors.New("output ref is required")
	}

	issuer, err := s.store.GetIssuer(ctx, issuerRef)
	if err != nil {
		return nil, fmt.Errorf("load issuer: %w", err)
	}

	issued, err := pki.IssueLeaf(issuer.ChainPEM, issuer.KeyPEM, issuer.Password, leafReq)
	if err != nil {
		return nil, err
	}

	bundle := store.LeafBundle{
		Name:     leafReq.CommonName,
		ChainPEM: issued.ChainPEM,
		KeyPEM:   issued.KeyPEM,
		RootPEM:  issued.RootPEM,
	}
	if err := s.store.PutLeaf(ctx, outRef, bundle, force); err != nil {
		return nil, fmt.Errorf("store leaf: %w", err)
	}

	serial := strings.ToLower(issued.Leaf.SerialNumber.Text(16))
	issuerSerial := strings.ToLower(issued.Issuer.SerialNumber.Text(16))
	if s.audit != nil {
		entry := audit.NewEntry(issued.Leaf, issued.Issuer, leafReq.CommonName, leafReq.Now)
		if err := s.audit.Record(entry); err != nil {
			return nil, fmt.Errorf("leaf serial %s stored but audit failed: %w", serial, err)
		}
	}

	return &IssueResult{
		Serial:       serial,
		IssuerSerial: issuerSerial,
		NotAfter:     issued.Leaf.NotAfter.UTC(),
	}, nil
}

// Fetch retrieves a leaf bundle from an op:// ref and writes it to OutDir.
func (s *Service) Fetch(ctx context.Context, req FetchRequest) error {
	if s.store == nil {
		return errors.New("store is required")
	}
	if !store.IsOpRef(req.Ref) {
		return fmt.Errorf("fetch ref %q must use op:// scheme", req.Ref)
	}
	if req.OutDir == "" {
		return errors.New("output directory is required")
	}
	if store.IsOpRef(req.OutDir) {
		return fmt.Errorf("fetch output %q must be a local directory", req.OutDir)
	}
	switch req.Format {
	case "", "pem":
		if req.Password != "" {
			return errors.New("pkcs12 password is only supported when format is pkcs12")
		}
	case "pkcs12":
		if req.Password == "" {
			return errors.New("pkcs12 password is required")
		}
	default:
		return fmt.Errorf("unsupported fetch format %q (expected pem or pkcs12)", req.Format)
	}

	bundle, err := s.store.GetLeaf(ctx, req.Ref)
	if err != nil {
		return fmt.Errorf("fetch leaf: %w", err)
	}
	if bundle.Name == "" {
		chain, err := pki.ParseChainPEM(bundle.ChainPEM)
		if err != nil {
			return fmt.Errorf("parse fetched leaf: %w", err)
		}
		bundle.Name = chain[0].Subject.CommonName
	}
	if req.Format != "pkcs12" {
		return s.store.PutLeaf(ctx, req.OutDir, *bundle, req.Force)
	}

	if err := store.ValidateLeafBundle(*bundle); err != nil {
		return err
	}
	p12Data, err := pki.EncodePKCS12Keystore(bundle.ChainPEM, bundle.KeyPEM, req.Password)
	if err != nil {
		return err
	}

	outPath := filepath.Join(req.OutDir, bundle.Name+".p12")
	if err := checkNotExists(outPath, req.Force); err != nil {
		return err
	}
	return files.WriteAll([]files.WriteSpec{{Path: outPath, Data: p12Data, Mode: 0o600}})
}

// ExportTruststore loads a CA chain from ref (op:// or local .crt) and writes
// a PKCS12 truststore atomically to OutPath.
func (s *Service) ExportTruststore(ctx context.Context, req TruststoreRequest) error {
	if s.store == nil {
		return errors.New("store is required")
	}
	if req.Ref == "" {
		return errors.New("CA ref is required")
	}
	if req.OutPath == "" {
		return errors.New("output path is required")
	}
	if store.IsOpRef(req.OutPath) {
		return fmt.Errorf("truststore output %q must be a local file path", req.OutPath)
	}
	if req.Password == "" {
		return errors.New("pkcs12 password is required")
	}

	chainPEM, err := s.store.GetCAChain(ctx, req.Ref)
	if err != nil {
		return fmt.Errorf("load CA chain: %w", err)
	}
	p12Data, err := pki.EncodePKCS12Truststore(chainPEM, req.Password)
	if err != nil {
		return err
	}
	if err := checkNotExists(req.OutPath, req.Force); err != nil {
		return err
	}
	return files.WriteAll([]files.WriteSpec{{Path: req.OutPath, Data: p12Data, Mode: 0o644}})
}

func checkNotExists(path string, force bool) error {
	if force {
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %s", store.ErrAlreadyExists, path)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	return nil
}

// Status inspects a leaf certificate at ref (op:// or local .crt) and returns
// its metadata. If the certificate is expired or not yet valid, Status returns
// both the parsed StatusResult and an error.
func (s *Service) Status(ctx context.Context, ref string) (*StatusResult, error) {
	if s.store == nil {
		return nil, errors.New("store is required")
	}
	if ref == "" {
		return nil, errors.New("ref is required")
	}
	bundle, err := s.store.GetLeaf(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("load leaf: %w", err)
	}
	chain, err := pki.ParseChainPEM(bundle.ChainPEM)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	leaf := chain[0]
	now := s.now().UTC()
	res := &StatusResult{
		Subject:  leaf.Subject.CommonName,
		SANs:     collectSANs(leaf),
		Serial:   strings.ToLower(leaf.SerialNumber.Text(16)),
		NotAfter: leaf.NotAfter.UTC(),
		DaysLeft: int(leaf.NotAfter.Sub(now).Hours() / 24),
	}
	if now.Before(leaf.NotBefore) {
		return res, fmt.Errorf("certificate %s is not valid before %s", res.Serial, leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(leaf.NotAfter) {
		return res, fmt.Errorf("certificate %s expired at %s", res.Serial, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return res, nil
}

func collectSANs(c *x509.Certificate) []string {
	sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
	sans = append(sans, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		sans = append(sans, net.IP(ip).String())
	}
	return sans
}
