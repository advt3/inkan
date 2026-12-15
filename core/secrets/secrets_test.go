package secrets_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/advt3/inkan/core/secrets"
	"github.com/advt3/inkan/core/store"
)

type fakeStore struct {
	items map[string]store.SecretBundle
	calls int
}

func newFakeStore() *fakeStore {
	return &fakeStore{items: make(map[string]store.SecretBundle)}
}

func (f *fakeStore) GetIssuer(context.Context, string) (*store.IssuerBundle, error) {
	return nil, errors.New("unexpected GetIssuer call")
}

func (f *fakeStore) PutIssuer(context.Context, string, store.IssuerBundle) error {
	return errors.New("unexpected PutIssuer call")
}

func (f *fakeStore) GetCAChain(context.Context, string) ([]byte, error) {
	return nil, errors.New("unexpected GetCAChain call")
}

func (f *fakeStore) GetLeaf(context.Context, string) (*store.LeafBundle, error) {
	return nil, errors.New("unexpected GetLeaf call")
}

func (f *fakeStore) PutLeaf(context.Context, string, store.LeafBundle, bool) error {
	return errors.New("unexpected PutLeaf call")
}

func (f *fakeStore) PutSecret(_ context.Context, ref string, bundle store.SecretBundle) error {
	f.calls++
	if !store.IsOpRef(ref) {
		return fmt.Errorf("secret ref %q must use op:// scheme", ref)
	}
	if _, exists := f.items[ref]; exists {
		return fmt.Errorf("%w: %s", store.ErrAlreadyExists, ref)
	}
	cp := store.SecretBundle{
		Category: bundle.Category,
		Fields:   append([]store.SecretField(nil), bundle.Fields...),
	}
	f.items[ref] = cp
	return nil
}

func TestGenerateCreatesItem(t *testing.T) {
	ctx := context.Background()
	req := secrets.Request{
		OutRef:   "op://v/example-update-server",
		Category: "login",
		Literals: []secrets.LiteralSpec{{Name: "username", Value: "hawkbitadmin"}},
		Fields: []secrets.FieldSpec{
			{Name: "password", Spec: "hex:16"},
			{Name: "db_password", Spec: "hex:24"},
		},
	}

	s1 := newFakeStore()
	res1, err := secrets.Generate(ctx, s1, req)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !res1.Created || res1.Ref != req.OutRef {
		t.Fatalf("unexpected result: %+v", res1)
	}
	if len(res1.Names) != 3 || res1.Names[0] != "username" || res1.Names[1] != "password" || res1.Names[2] != "db_password" {
		t.Fatalf("unexpected field names order: %v", res1.Names)
	}

	b1, ok := s1.items[req.OutRef]
	if !ok || b1.Category != "login" || len(b1.Fields) != 3 {
		t.Fatalf("unexpected stored bundle: %+v", b1)
	}
	if b1.Fields[0].Name != "username" || b1.Fields[0].Value != "hawkbitadmin" || b1.Fields[0].Concealed {
		t.Fatalf("unexpected username field: %+v", b1.Fields[0])
	}
	if b1.Fields[1].Name != "password" || !b1.Fields[1].Concealed || len(b1.Fields[1].Value) != 32 {
		t.Fatalf("unexpected password field: %+v", b1.Fields[1])
	}
	if _, err := hex.DecodeString(b1.Fields[1].Value); err != nil {
		t.Fatalf("password is not valid hex: %v", err)
	}
	if b1.Fields[2].Name != "db_password" || !b1.Fields[2].Concealed || len(b1.Fields[2].Value) != 48 {
		t.Fatalf("unexpected db_password field: %+v", b1.Fields[2])
	}
	if _, err := hex.DecodeString(b1.Fields[2].Value); err != nil {
		t.Fatalf("db_password is not valid hex: %v", err)
	}

	s2 := newFakeStore()
	if _, err := secrets.Generate(ctx, s2, req); err != nil {
		t.Fatalf("second Generate failed: %v", err)
	}
	b2 := s2.items[req.OutRef]
	if b1.Fields[1].Value == b2.Fields[1].Value || b1.Fields[2].Value == b2.Fields[2].Value {
		t.Fatal("expected distinct random values across runs")
	}
}

func TestGenerateIfMissingSkipsExisting(t *testing.T) {
	ctx := context.Background()
	st := newFakeStore()
	existing := store.SecretBundle{
		Category: "secure-note",
		Fields:   []store.SecretField{{Name: "password", Value: "original", Concealed: true}},
	}
	st.items["op://v/existing"] = existing

	req := secrets.Request{
		OutRef:   "op://v/existing",
		Category: "secure-note",
		Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
	}

	if _, err := secrets.Generate(ctx, st, req); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists without IfMissing, got %v", err)
	}
	if st.items["op://v/existing"].Fields[0].Value != "original" {
		t.Fatal("existing item was modified")
	}

	req.IfMissing = true
	res, err := secrets.Generate(ctx, st, req)
	if err != nil {
		t.Fatalf("expected nil error with IfMissing, got %v", err)
	}
	if res.Created {
		t.Fatal("expected Created=false when item already exists")
	}
	if st.items["op://v/existing"].Fields[0].Value != "original" {
		t.Fatal("existing item was modified with IfMissing")
	}
}

func TestGenerateRejectsInvalidInput(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		req  secrets.Request
	}{
		{
			name: "non-op out",
			req: secrets.Request{
				OutRef:   "/tmp/secret",
				Category: "secure-note",
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
			},
		},
		{
			name: "no fields",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Literals: []secrets.LiteralSpec{{Name: "username", Value: "admin"}},
			},
		},
		{
			name: "empty field name",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Fields:   []secrets.FieldSpec{{Name: "", Spec: "hex:16"}},
			},
		},
		{
			name: "invalid field name",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Fields:   []secrets.FieldSpec{{Name: "Bad-Name", Spec: "hex:16"}},
			},
		},
		{
			name: "duplicate field name",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Fields: []secrets.FieldSpec{
					{Name: "password", Spec: "hex:16"},
					{Name: "password", Spec: "hex:16"},
				},
			},
		},
		{
			name: "invalid set name",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "login",
				Literals: []secrets.LiteralSpec{{Name: "1bad", Value: "v"}},
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
			},
		},
		{
			name: "duplicate set name",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "login",
				Literals: []secrets.LiteralSpec{
					{Name: "username", Value: "a"},
					{Name: "username", Value: "b"},
				},
				Fields: []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
			},
		},
		{
			name: "set collides with field",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "login",
				Literals: []secrets.LiteralSpec{{Name: "password", Value: "a"}},
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
			},
		},
		{
			name: "empty set value",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "login",
				Literals: []secrets.LiteralSpec{{Name: "username", Value: ""}},
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
			},
		},
		{
			name: "non-hex spec",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "base64:16"}},
			},
		},
		{
			name: "hex bytes too small",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:15"}},
			},
		},
		{
			name: "hex bytes too large",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "secure-note",
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:129"}},
			},
		},
		{
			name: "unknown category",
			req: secrets.Request{
				OutRef:   "op://v/item",
				Category: "password",
				Fields:   []secrets.FieldSpec{{Name: "password", Spec: "hex:16"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newFakeStore()
			if _, err := secrets.Generate(ctx, st, tc.req); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if st.calls != 0 {
				t.Fatalf("expected zero store calls on validation error, got %d", st.calls)
			}
		})
	}
}
