package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/advt3/inkan/core/internal/files"
	"github.com/advt3/inkan/core/pki"
)

// FSStore implements leaf storage on the local filesystem.
type FSStore struct{}

// GetIssuer is unsupported on the local filesystem so CA keys never touch disk.
func (s *FSStore) GetIssuer(_ context.Context, ref string) (*IssuerBundle, error) {
	return nil, fmt.Errorf("cannot load issuer from local path %q: CA material requires op://", ref)
}

// PutIssuer is unsupported on the local filesystem so CA keys never touch disk.
func (s *FSStore) PutIssuer(_ context.Context, ref string, _ IssuerBundle) error {
	return fmt.Errorf("cannot store issuer to local path %q: CA material requires op://", ref)
}

// PutSecret is unsupported on the local filesystem so generated secrets never touch disk.
func (s *FSStore) PutSecret(_ context.Context, ref string, _ SecretBundle) error {
	return fmt.Errorf("cannot store secret to local path %q: secret material requires op://", ref)
}

// GetCAChain reads a CA certificate chain PEM from a local file path.
func (s *FSStore) GetCAChain(_ context.Context, ref string) ([]byte, error) {
	data, err := os.ReadFile(ref)
	if err != nil {
		return nil, fmt.Errorf("read CA chain %s: %w", ref, err)
	}
	return data, nil
}

// GetLeaf reads a certificate PEM from a local file path.
func (s *FSStore) GetLeaf(_ context.Context, ref string) (*LeafBundle, error) {
	data, err := os.ReadFile(ref)
	if err != nil {
		return nil, fmt.Errorf("read certificate %s: %w", ref, err)
	}
	return &LeafBundle{
		Name:     filepath.Base(ref),
		ChainPEM: data,
	}, nil
}

// PutLeaf atomically writes <cn>.key (0600), <cn>.crt (0644), and root.crt (0644)
// to dir. Bundles containing any CA certificate are rejected.
func (s *FSStore) PutLeaf(_ context.Context, dir string, bundle LeafBundle, force bool) error {
	if err := ValidateLeafBundle(bundle); err != nil {
		return err
	}

	crtPath := filepath.Join(dir, bundle.Name+".crt")
	keyPath := filepath.Join(dir, bundle.Name+".key")
	rootPath := filepath.Join(dir, "root.crt")
	if !force {
		for _, p := range []string{crtPath, keyPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%w: %s", ErrAlreadyExists, p)
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("stat %s: %w", p, err)
			}
		}
	}

	specs := []files.WriteSpec{
		{Path: keyPath, Data: bundle.KeyPEM, Mode: 0o600},
		{Path: crtPath, Data: bundle.ChainPEM, Mode: 0o644},
	}
	if len(bundle.RootPEM) > 0 {
		existing, err := os.ReadFile(rootPath)
		switch {
		case err == nil && bytes.Equal(existing, bundle.RootPEM):
			// Same root already present; leave it untouched.
		case err == nil && !force:
			return fmt.Errorf("%w: %s holds a different root", ErrAlreadyExists, rootPath)
		case err != nil && !os.IsNotExist(err):
			return fmt.Errorf("read %s: %w", rootPath, err)
		default:
			specs = append(specs, files.WriteSpec{Path: rootPath, Data: bundle.RootPEM, Mode: 0o644})
		}
	}
	return files.WriteAll(specs)
}

// ValidateLeafBundle checks that bundle does not contain a CA certificate and
// has a safe leaf name for directory output.
func ValidateLeafBundle(bundle LeafBundle) error {
	isCA, err := pki.HasCACert(bundle.ChainPEM)
	if err != nil {
		return fmt.Errorf("inspect leaf chain: %w", err)
	}
	if isCA {
		return errors.New("refusing to store CA certificate in leaf bundle")
	}
	return ValidateLeafName(bundle.Name)
}

// ValidateLeafName rejects names that would escape the output directory or
// collide with root.crt.
func ValidateLeafName(name string) error {
	if name == "" {
		return errors.New("leaf name is required for directory output")
	}
	if name == "." || name == ".." || name == "root" || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("leaf name %q is not a safe file name", name)
	}
	return nil
}
