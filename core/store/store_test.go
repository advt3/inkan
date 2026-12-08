package store_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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
	it := onepassword.Item{ID: params.Title, Title: params.Title, VaultID: params.VaultID}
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
	chainPEM := append(append([]byte{}, caPEM...), caPEM...)
	if _, err := pki.IssueLeaf(chainPEM, encKeyPEM, []byte("wrong-password"), pki.LeafRequest{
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
	leafChain, err := pki.IssueLeaf(chainPEM, encKeyPEM, []byte("right-pass"), pki.LeafRequest{
		Purpose:    pki.PurposeClient,
		CommonName: "dev-1",
		Days:       1,
		Now:        time.Now().UTC().Add(-time.Hour),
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
}
