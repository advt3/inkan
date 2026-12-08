package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// ErrAlreadyExists is returned when PutLeaf targets an existing item/file without force.
var ErrAlreadyExists = errors.New("destination already exists")

// LookupEnv resolves environment variables without reading os.LookupEnv directly.
type LookupEnv func(key string) (string, bool)

// IssuerBundle holds the encrypted CA material loaded from 1Password.
type IssuerBundle struct {
	ChainPEM []byte
	KeyPEM   []byte
	Password []byte
}

// LeafBundle holds leaf certificate chain, unencrypted private key, and optional root CA.
type LeafBundle struct {
	Name     string
	ChainPEM []byte
	KeyPEM   []byte
	RootPEM  []byte
}

// SecretField holds a single field to be written to a 1Password secret item.
type SecretField struct {
	Name      string
	Value     string
	Concealed bool
}

// SecretBundle holds the category and fields for a generated secret item.
type SecretBundle struct {
	Category string
	Fields   []SecretField
}

// Store abstracts certificate storage across 1Password (op://) and local filesystem paths.
type Store interface {
	GetIssuer(ctx context.Context, ref string) (*IssuerBundle, error)
	PutIssuer(ctx context.Context, ref string, bundle IssuerBundle) error
	GetCAChain(ctx context.Context, ref string) ([]byte, error)
	GetLeaf(ctx context.Context, ref string) (*LeafBundle, error)
	PutLeaf(ctx context.Context, ref string, bundle LeafBundle, force bool) error
	PutSecret(ctx context.Context, ref string, bundle SecretBundle) error
}

// IsOpRef reports whether ref is a 1Password reference.
func IsOpRef(ref string) bool {
	return strings.HasPrefix(ref, "op://")
}

// ParseOpRef parses an op://vault/item reference into vault and item names.
func ParseOpRef(ref string) (vault, item string, err error) {
	if !IsOpRef(ref) {
		return "", "", fmt.Errorf("invalid op:// reference %q", ref)
	}
	rest := strings.TrimPrefix(ref, "op://")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("invalid op:// reference %q: expected op://vault/item", ref)
	}
	return parts[0], parts[1], nil
}

// OpClientFactory constructs an OpClient on demand.
type OpClientFactory func(ctx context.Context) (OpClient, error)

// Router routes op:// references to 1Password and all other paths to the filesystem.
type Router struct {
	fs        *FSStore
	opFactory OpClientFactory

	mu     sync.Mutex
	opInit *OpStore
}

// NewRouter creates a Store that routes op:// refs to 1Password (initialized lazily)
// and local paths to FSStore.
func NewRouter(lookup LookupEnv) *Router {
	return NewRouterWithFactory(func(ctx context.Context) (OpClient, error) {
		return NewSDKClient(ctx, lookup)
	})
}

// NewRouterWithFactory creates a Router with a custom OpClientFactory (useful for tests).
func NewRouterWithFactory(factory OpClientFactory) *Router {
	return &Router{
		fs:        &FSStore{},
		opFactory: factory,
	}
}

func (r *Router) opStore(ctx context.Context) (*OpStore, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.opInit != nil {
		return r.opInit, nil
	}
	client, err := r.opFactory(ctx)
	if err != nil {
		return nil, err
	}
	r.opInit = &OpStore{client: client}
	return r.opInit, nil
}

// GetIssuer loads CA material; only op:// references are permitted.
func (r *Router) GetIssuer(ctx context.Context, ref string) (*IssuerBundle, error) {
	if !IsOpRef(ref) {
		return nil, fmt.Errorf("issuer ref %q must use op:// scheme", ref)
	}
	op, err := r.opStore(ctx)
	if err != nil {
		return nil, err
	}
	return op.GetIssuer(ctx, ref)
}

// PutIssuer creates a CA item in 1Password; only op:// references are permitted.
func (r *Router) PutIssuer(ctx context.Context, ref string, bundle IssuerBundle) error {
	if !IsOpRef(ref) {
		return fmt.Errorf("issuer ref %q must use op:// scheme", ref)
	}
	op, err := r.opStore(ctx)
	if err != nil {
		return err
	}
	return op.PutIssuer(ctx, ref, bundle)
}

// GetCAChain reads only the CA certificate chain from 1Password or a local PEM file.
func (r *Router) GetCAChain(ctx context.Context, ref string) ([]byte, error) {
	if IsOpRef(ref) {
		op, err := r.opStore(ctx)
		if err != nil {
			return nil, err
		}
		return op.GetCAChain(ctx, ref)
	}
	return r.fs.GetCAChain(ctx, ref)
}

// GetLeaf loads a leaf bundle from 1Password or a local file path.
func (r *Router) GetLeaf(ctx context.Context, ref string) (*LeafBundle, error) {
	if IsOpRef(ref) {
		op, err := r.opStore(ctx)
		if err != nil {
			return nil, err
		}
		return op.GetLeaf(ctx, ref)
	}
	return r.fs.GetLeaf(ctx, ref)
}

// PutLeaf stores a leaf bundle to 1Password or a local directory.
func (r *Router) PutLeaf(ctx context.Context, ref string, bundle LeafBundle, force bool) error {
	if IsOpRef(ref) {
		op, err := r.opStore(ctx)
		if err != nil {
			return err
		}
		return op.PutLeaf(ctx, ref, bundle, force)
	}
	return r.fs.PutLeaf(ctx, ref, bundle, force)
}

// PutSecret creates a secret item in 1Password; only op:// references are permitted.
func (r *Router) PutSecret(ctx context.Context, ref string, bundle SecretBundle) error {
	if !IsOpRef(ref) {
		return fmt.Errorf("secret ref %q must use op:// scheme", ref)
	}
	op, err := r.opStore(ctx)
	if err != nil {
		return err
	}
	return op.PutSecret(ctx, ref, bundle)
}
