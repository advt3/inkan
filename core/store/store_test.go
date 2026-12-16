package store_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1password/onepassword-sdk-go"
	"github.com/advt3/inkan/core/pki"
	"github.com/advt3/inkan/core/store"
	"go.step.sm/crypto/pemutil"
)

type fakeOpClient struct {
	vaults map[string]string
	items  map[string]*onepassword.Item
	files  map[string][]byte
}

func newFakeOpClient() *fakeOpClient {
	return &fakeOpClient{
		vaults: map[string]string{"infra": "v1"},
		items:  make(map[string]*onepassword.Item),
		files:  make(map[string][]byte),
	}
}

func (f *fakeOpClient) ResolveVaultID(_ context.Context, vault string) (string, error) {
	if id, ok := f.vaults[vault]; ok {
		return id, nil
	}
	return "", os.ErrNotExist
}

func (f *fakeOpClient) GetItem(_ context.Context, _, titleOrID string) (*onepassword.Item, error) {
	return f.items[titleOrID], nil
}

func (f *fakeOpClient) ReadFile(_ context.Context, _, itemID string, attr onepassword.FileAttributes) ([]byte, error) {
	return f.files[itemID+"/"+attr.ID], nil
}

func (f *fakeOpClient) CreateItem(_ context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error) {
	it := onepassword.Item{
		ID:       params.Title,
		Title:    params.Title,
		Category: params.Category,
		VaultID:  params.VaultID,
		Fields:   append([]onepassword.ItemField(nil), params.Fields...),
	}
	for _, fp := range params.Files {
		it.Files = append(it.Files, onepassword.ItemFile{
			FieldID:    fp.FieldID,
			Attributes: onepassword.FileAttributes{ID: fp.FieldID, Name: fp.Name},
		})
		f.files[it.ID+"/"+fp.FieldID] = fp.Content
	}
	f.items[it.Title] = &it
	return it, nil
}

func makeSelfSignedCA(t *testing.T) ([]byte, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := pemutil.Serialize(k, pemutil.WithPassword([]byte("right-pass")))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(blk)
}

func TestStoresRejectBadConfigAndCABundles(t *testing.T) {
	ctx := context.Background()

	// 1. Neither or both OP_SERVICE_ACCOUNT_TOKEN and OP_ACCOUNT must fail fast.
	for _, env := range []map[string]string{
		{},
		{"OP_SERVICE_ACCOUNT_TOKEN": "secret-tok", "OP_ACCOUNT": "acct"},
	} {
		lookup := func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}
		_, err := store.NewSDKClient(ctx, lookup)
		if err == nil {
			t.Fatalf("expected NewSDKClient to fail for env %v", env)
		}
		if strings.Contains(err.Error(), "secret-tok") {
			t.Fatal("error leaked secret token")
		}
	}

	// 2. Invalid op://vault/item refs must fail fast.
	for _, badRef := range []string{"op://", "op://onlyvault", "op://v/i/extra", "op:///item", "/local/path"} {
		if _, _, err := store.ParseOpRef(badRef); err == nil {
			t.Fatalf("expected ParseOpRef to reject %q", badRef)
		}
	}

	// 3. Wrong issuer password fails decrypt without signing or writing.
	caPEM, encKeyPEM := makeSelfSignedCA(t)
	root, err := pki.InitRootCA(pki.RootCARequest{CommonName: "root", Days: 10})
	if err != nil {
		t.Fatal(err)
	}
	inter, err := pki.IssueIntermediateCA(root.ChainPEM, root.KeyPEM, root.Password, pki.IntermediateCARequest{
		CommonName: "inter", EKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, Days: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.IssueLeaf(inter.ChainPEM, inter.KeyPEM, []byte("wrong-password"), pki.LeafRequest{
		Purpose:    pki.PurposeClient,
		CommonName: "dev-1",
		Days:       10,
	}); err == nil {
		t.Fatal("expected IssueLeaf to fail on wrong issuer password")
	} else if strings.Contains(err.Error(), "wrong-password") {
		t.Fatal("error leaked password")
	}

	// 4. IsCA bundle sent to op or fs PutLeaf must be rejected with nothing written.
	caBundle := store.LeafBundle{Name: "rogue-ca", ChainPEM: caPEM, KeyPEM: []byte("key")}
	fakeOp := newFakeOpClient()
	opStore := store.NewOpStore(fakeOp)
	if err := opStore.PutLeaf(ctx, "op://infra/rogue-ca", caBundle, false); err == nil {
		t.Fatal("expected op PutLeaf to reject IsCA bundle")
	}
	if len(fakeOp.items) != 0 {
		t.Fatal("op PutLeaf wrote item despite IsCA rejection")
	}

	tmpDir := t.TempDir()
	fsStore := &store.FSStore{}
	if err := fsStore.PutLeaf(ctx, tmpDir, caBundle, false); err == nil {
		t.Fatal("expected fs PutLeaf to reject IsCA bundle")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "rogue-ca.key")); !os.IsNotExist(err) {
		t.Fatal("fs PutLeaf wrote key despite IsCA rejection")
	}

	// 5. --force is not supported for 1Password leaf items.
	leafChain, err := pki.IssueLeaf(inter.ChainPEM, inter.KeyPEM, inter.Password, pki.LeafRequest{
		Purpose:    pki.PurposeClient,
		CommonName: "dev-1",
		Days:       1,
	})
	if err != nil {
		t.Fatalf("IssueLeaf failed: %v", err)
	}
	if err := opStore.PutLeaf(ctx, "op://infra/dev-1", store.LeafBundle{
		Name:     "dev-1",
		ChainPEM: leafChain.ChainPEM,
		KeyPEM:   leafChain.KeyPEM,
	}, true); err == nil {
		t.Fatal("expected op PutLeaf to reject force=true")
	}
	if len(fakeOp.items) != 0 {
		t.Fatal("op PutLeaf wrote item despite force rejection")
	}

	// 6. PutIssuer creates CA item, rejects duplicates, and Router/FSStore reject non-op:// refs.
	router := store.NewRouterWithFactory(func(context.Context) (store.OpClient, error) {
		return fakeOp, nil
	})
	if err := router.PutIssuer(ctx, tmpDir, store.IssuerBundle{
		ChainPEM: caPEM, KeyPEM: encKeyPEM, Password: []byte("right-pass"),
	}); err == nil {
		t.Fatal("expected Router.PutIssuer to reject local path")
	}
	if err := fsStore.PutIssuer(ctx, tmpDir, store.IssuerBundle{
		ChainPEM: caPEM, KeyPEM: encKeyPEM, Password: []byte("right-pass"),
	}); err == nil {
		t.Fatal("expected FSStore.PutIssuer to reject local path")
	}
	if err := router.PutIssuer(ctx, "op://infra/root-ca", store.IssuerBundle{
		ChainPEM: caPEM, KeyPEM: encKeyPEM, Password: []byte("right-pass"),
	}); err != nil {
		t.Fatalf("Router.PutIssuer failed: %v", err)
	}
	if err := router.PutIssuer(ctx, "op://infra/root-ca", store.IssuerBundle{
		ChainPEM: caPEM, KeyPEM: encKeyPEM, Password: []byte("right-pass"),
	}); err == nil {
		t.Fatal("expected Router.PutIssuer to reject duplicate item")
	}
	gotChain, err := router.GetCAChain(ctx, "op://infra/root-ca")
	if err != nil || string(gotChain) != string(caPEM) {
		t.Fatalf("GetCAChain mismatch: err=%v", err)
	}
}

func TestPutSecretRefusesOverwriteAndNonOp(t *testing.T) {
	ctx := context.Background()
	fakeOp := newFakeOpClient()
	opStore := store.NewOpStore(fakeOp)
	fsStore := &store.FSStore{}
	router := store.NewRouterWithFactory(func(context.Context) (store.OpClient, error) {
		return fakeOp, nil
	})

	bundle := store.SecretBundle{
		Category: "login",
		Fields: []store.SecretField{
			{Name: "username", Value: "hawkbitadmin", Concealed: false},
			{Name: "password", Value: "deadbeef", Concealed: true},
		},
	}

	if err := router.PutSecret(ctx, t.TempDir(), bundle); err == nil {
		t.Fatal("expected Router.PutSecret to reject local path")
	}
	if err := fsStore.PutSecret(ctx, "/tmp/secret", bundle); err == nil {
		t.Fatal("expected FSStore.PutSecret to reject local path")
	}
	if err := opStore.PutSecret(ctx, "/tmp/secret", bundle); err == nil {
		t.Fatal("expected OpStore.PutSecret to reject non-op:// ref")
	}
	if len(fakeOp.items) != 0 {
		t.Fatal("PutSecret wrote item despite non-op:// rejection")
	}

	if err := router.PutSecret(ctx, "op://infra/app-secret", bundle); err != nil {
		t.Fatalf("Router.PutSecret failed: %v", err)
	}
	it := fakeOp.items["app-secret"]
	if it == nil {
		t.Fatal("expected app-secret item to be created")
	}
	if it.Category != onepassword.ItemCategoryLogin {
		t.Fatalf("expected Login category, got %q", it.Category)
	}
	if len(it.Fields) != 2 {
		t.Fatalf("expected 2 fields, got %d", len(it.Fields))
	}
	if it.Fields[0].ID != "username" || it.Fields[0].Title != "username" ||
		it.Fields[0].FieldType != onepassword.ItemFieldTypeText || it.Fields[0].Value != "hawkbitadmin" {
		t.Fatalf("unexpected username field: %+v", it.Fields[0])
	}
	if it.Fields[1].ID != "password" || it.Fields[1].Title != "password" ||
		it.Fields[1].FieldType != onepassword.ItemFieldTypeConcealed || it.Fields[1].Value != "deadbeef" {
		t.Fatalf("unexpected password field: %+v", it.Fields[1])
	}

	err := opStore.PutSecret(ctx, "op://infra/app-secret", bundle)
	if !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists on duplicate item, got %v", err)
	}
}
