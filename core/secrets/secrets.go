package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/advt3/inkan/core/store"
)

const (
	minHexBytes = 16
	maxHexBytes = 128
)

var validNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// LiteralSpec defines a fixed non-secret text field from --set.
type LiteralSpec struct {
	Name  string
	Value string
}

// FieldSpec defines a generated secret field from --field.
type FieldSpec struct {
	Name string
	Spec string
}

// Request describes a secret generation operation.
type Request struct {
	OutRef    string
	Category  string
	Literals  []LiteralSpec
	Fields    []FieldSpec
	IfMissing bool
}

// Result describes the outcome of Generate without exposing secret values.
type Result struct {
	Ref     string
	Created bool
	Names   []string
}

// ParseLiteralSpec parses a "name=value" flag value into a LiteralSpec.
func ParseLiteralSpec(raw string) (LiteralSpec, error) {
	name, val, ok := strings.Cut(raw, "=")
	if !ok {
		return LiteralSpec{}, fmt.Errorf("invalid --set %q: expected name=value", raw)
	}
	return LiteralSpec{Name: name, Value: val}, nil
}

// ParseFieldSpec parses a "name=spec" flag value into a FieldSpec.
func ParseFieldSpec(raw string) (FieldSpec, error) {
	name, spec, ok := strings.Cut(raw, "=")
	if !ok {
		return FieldSpec{}, fmt.Errorf("invalid --field %q: expected name=hex:<n>", raw)
	}
	return FieldSpec{Name: name, Spec: spec}, nil
}

// Validate checks a Request before any random bytes are drawn or store calls are made.
func Validate(req Request) error {
	if _, _, err := store.ParseOpRef(req.OutRef); err != nil {
		return err
	}
	switch req.Category {
	case "login", "secure-note":
	default:
		return fmt.Errorf("unknown --category %q: expected login or secure-note", req.Category)
	}
	if len(req.Fields) == 0 {
		return errors.New("at least one --field is required")
	}

	seen := make(map[string]struct{}, len(req.Literals)+len(req.Fields))
	for _, lit := range req.Literals {
		if !validNameRe.MatchString(lit.Name) {
			return fmt.Errorf("invalid --set field name %q: must match [a-z][a-z0-9_]*", lit.Name)
		}
		if lit.Value == "" {
			return fmt.Errorf("--set %q requires a non-empty value", lit.Name)
		}
		if _, dup := seen[lit.Name]; dup {
			return fmt.Errorf("duplicate field name %q", lit.Name)
		}
		seen[lit.Name] = struct{}{}
	}
	for _, f := range req.Fields {
		if !validNameRe.MatchString(f.Name) {
			return fmt.Errorf("invalid --field name %q: must match [a-z][a-z0-9_]*", f.Name)
		}
		if _, dup := seen[f.Name]; dup {
			return fmt.Errorf("duplicate field name %q", f.Name)
		}
		seen[f.Name] = struct{}{}
		if _, err := parseHexBytes(f.Spec); err != nil {
			return fmt.Errorf("invalid spec for --field %q: %w", f.Name, err)
		}
	}
	return nil
}

func parseHexBytes(spec string) (int, error) {
	rest, ok := strings.CutPrefix(spec, "hex:")
	if !ok || rest == "" || strings.ContainsAny(rest, "+- \t") {
		return 0, fmt.Errorf("expected hex:<n>, got %q", spec)
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, fmt.Errorf("expected hex:<n>, got %q", spec)
	}
	if n < minHexBytes || n > maxHexBytes {
		return 0, fmt.Errorf("byte count %d out of range (%d-%d)", n, minHexBytes, maxHexBytes)
	}
	return n, nil
}

// Generate validates req, generates random secret fields, and writes the item
// to 1Password via st.PutSecret.
func Generate(ctx context.Context, st store.Store, req Request) (Result, error) {
	if err := Validate(req); err != nil {
		return Result{}, err
	}

	fields := make([]store.SecretField, 0, len(req.Literals)+len(req.Fields))
	names := make([]string, 0, len(req.Literals)+len(req.Fields))

	for _, lit := range req.Literals {
		fields = append(fields, store.SecretField{
			Name:      lit.Name,
			Value:     lit.Value,
			Concealed: false,
		})
		names = append(names, lit.Name)
	}

	for _, f := range req.Fields {
		n, err := parseHexBytes(f.Spec)
		if err != nil {
			return Result{}, err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return Result{}, fmt.Errorf("generate random bytes for %q: %w", f.Name, err)
		}
		fields = append(fields, store.SecretField{
			Name:      f.Name,
			Value:     hex.EncodeToString(buf),
			Concealed: true,
		})
		names = append(names, f.Name)
	}

	err := st.PutSecret(ctx, req.OutRef, store.SecretBundle{
		Category: req.Category,
		Fields:   fields,
	})
	if err != nil {
		if req.IfMissing && errors.Is(err, store.ErrAlreadyExists) {
			return Result{Ref: req.OutRef, Created: false, Names: names}, nil
		}
		return Result{}, err
	}
	return Result{Ref: req.OutRef, Created: true, Names: names}, nil
}
