package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/1password/onepassword-sdk-go"
	"github.com/advt3/inkan/core/pki"
)

// OpClient abstracts the 1Password SDK operations needed by OpStore.
type OpClient interface {
	ResolveVaultID(ctx context.Context, vault string) (string, error)
	GetItem(ctx context.Context, vaultID, titleOrID string) (*onepassword.Item, error)
	ReadFile(ctx context.Context, vaultID, itemID string, attr onepassword.FileAttributes) ([]byte, error)
	CreateItem(ctx context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error)
}

type sdkClient struct {
	c *onepassword.Client
}

// NewSDKClient authenticates to 1Password using either OP_SERVICE_ACCOUNT_TOKEN
// or OP_ACCOUNT. Setting neither or both returns an error.
func NewSDKClient(ctx context.Context, lookup LookupEnv) (OpClient, error) {
	if lookup == nil {
		return nil, errors.New("env lookup function is required")
	}
	token, hasToken := lookup("OP_SERVICE_ACCOUNT_TOKEN")
	hasToken = hasToken && strings.TrimSpace(token) != ""
	account, hasAccount := lookup("OP_ACCOUNT")
	hasAccount = hasAccount && strings.TrimSpace(account) != ""

	if hasToken == hasAccount {
		return nil, errors.New("set exactly one of OP_SERVICE_ACCOUNT_TOKEN or OP_ACCOUNT")
	}

	var opt onepassword.ClientOption
	if hasToken {
		opt = onepassword.WithServiceAccountToken(token)
	} else {
		opt = onepassword.WithDesktopAppIntegration(account)
	}
	c, err := onepassword.NewClient(ctx, opt, onepassword.WithIntegrationInfo("inkan", "v0.1.1"))
	if err != nil {
		return nil, fmt.Errorf("init 1Password client: %w", err)
	}
	return &sdkClient{c: c}, nil
}

func (s *sdkClient) ResolveVaultID(ctx context.Context, vault string) (string, error) {
	vaults, err := s.c.Vaults().List(ctx)
	if err != nil {
		return "", fmt.Errorf("list vaults: %w", err)
	}
	return matchVaultID(vaults, vault)
}

func (s *sdkClient) GetItem(ctx context.Context, vaultID, titleOrID string) (*onepassword.Item, error) {
	items, err := s.c.Items().List(ctx, vaultID)
	if err != nil {
		return nil, fmt.Errorf("list items: %w", err)
	}
	itemID, err := matchItemID(items, titleOrID)
	if err != nil || itemID == "" {
		return nil, err
	}
	it, err := s.c.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return nil, fmt.Errorf("get item %q: %w", titleOrID, err)
	}
	return &it, nil
}

// matchVaultID returns the ID of the vault named by ID or by a unique title.
func matchVaultID(vaults []onepassword.VaultOverview, ref string) (string, error) {
	var byTitle []string
	for _, v := range vaults {
		if v.ID == ref {
			return v.ID, nil
		}
		if v.Title == ref {
			byTitle = append(byTitle, v.ID)
		}
	}
	switch len(byTitle) {
	case 0:
		return "", fmt.Errorf("vault %q not found", ref)
	case 1:
		return byTitle[0], nil
	default:
		return "", fmt.Errorf("%d vaults are titled %q; use the vault ID", len(byTitle), ref)
	}
}

// matchItemID returns the ID of the item named by ID or by a unique title, or
// "" if there is none.
func matchItemID(items []onepassword.ItemOverview, ref string) (string, error) {
	var byTitle []string
	for _, it := range items {
		if it.ID == ref {
			return it.ID, nil
		}
		if it.Title == ref {
			byTitle = append(byTitle, it.ID)
		}
	}
	switch len(byTitle) {
	case 0:
		return "", nil
	case 1:
		return byTitle[0], nil
	default:
		return "", fmt.Errorf("%d items are titled %q; use the item ID", len(byTitle), ref)
	}
}

func (s *sdkClient) ReadFile(ctx context.Context, vaultID, itemID string, attr onepassword.FileAttributes) ([]byte, error) {
	return s.c.Items().Files().Read(ctx, vaultID, itemID, attr)
}

func (s *sdkClient) CreateItem(ctx context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error) {
	return s.c.Items().Create(ctx, params)
}

// OpStore reads CA/leaf items and writes leaf items in 1Password.
type OpStore struct {
	client OpClient
}

// NewOpStore wraps an OpClient.
func NewOpStore(client OpClient) *OpStore {
	return &OpStore{client: client}
}

// GetIssuer loads chain, encrypted key, and password from a 1Password CA item.
func (s *OpStore) GetIssuer(ctx context.Context, ref string) (*IssuerBundle, error) {
	vault, itemName, err := ParseOpRef(ref)
	if err != nil {
		return nil, err
	}
	vaultID, err := s.client.ResolveVaultID(ctx, vault)
	if err != nil {
		return nil, err
	}
	it, err := s.client.GetItem(ctx, vaultID, itemName)
	if err != nil {
		return nil, err
	}
	if it == nil {
		return nil, fmt.Errorf("issuer item %q not found", ref)
	}

	chainFile, ok := findItemFile(it.Files, "chain")
	if !ok {
		return nil, fmt.Errorf("issuer item %q missing chain file", ref)
	}
	keyFile, ok := findItemFile(it.Files, "key")
	if !ok {
		return nil, fmt.Errorf("issuer item %q missing key file", ref)
	}
	pass, ok := findItemField(it.Fields, "password")
	if !ok {
		return nil, fmt.Errorf("issuer item %q missing password field", ref)
	}

	chainPEM, err := s.client.ReadFile(ctx, vaultID, it.ID, chainFile.Attributes)
	if err != nil {
		return nil, fmt.Errorf("read issuer chain: %w", err)
	}
	keyPEM, err := s.client.ReadFile(ctx, vaultID, it.ID, keyFile.Attributes)
	if err != nil {
		return nil, fmt.Errorf("read issuer key: %w", err)
	}
	return &IssuerBundle{
		ChainPEM: chainPEM,
		KeyPEM:   keyPEM,
		Password: []byte(pass),
	}, nil
}

// PutIssuer creates a new CA Secure Note item in 1Password with chain, key, and
// a concealed password field in one section. Existing items are never overwritten.
func (s *OpStore) PutIssuer(ctx context.Context, ref string, bundle IssuerBundle) error {
	if len(bundle.ChainPEM) == 0 || len(bundle.KeyPEM) == 0 || len(bundle.Password) == 0 {
		return errors.New("issuer bundle requires chain, key, and password")
	}
	vault, itemName, err := ParseOpRef(ref)
	if err != nil {
		return err
	}
	vaultID, err := s.client.ResolveVaultID(ctx, vault)
	if err != nil {
		return err
	}
	existing, err := s.client.GetItem(ctx, vaultID, itemName)
	if err != nil {
		return err
	}
	if existing != nil {
		return fmt.Errorf("%w: %s", ErrAlreadyExists, ref)
	}

	sectionID := leafFileSection
	_, err = s.client.CreateItem(ctx, onepassword.ItemCreateParams{
		Category: onepassword.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    itemName,
		Sections: []onepassword.ItemSection{{ID: sectionID, Title: "Certificate"}},
		Fields: []onepassword.ItemField{
			{
				ID:        "password",
				Title:     "password",
				SectionID: &sectionID,
				FieldType: onepassword.ItemFieldTypeConcealed,
				Value:     string(bundle.Password),
			},
		},
		Files: []onepassword.FileCreateParams{
			{Name: "chain.crt", Content: bundle.ChainPEM, SectionID: sectionID, FieldID: "chain"},
			{Name: "key.pem", Content: bundle.KeyPEM, SectionID: sectionID, FieldID: "key"},
		},
	})
	if err != nil {
		return fmt.Errorf("create issuer item %q: %w", ref, err)
	}
	return nil
}

// GetCAChain reads only the chain file from a 1Password CA item without reading key or password.
func (s *OpStore) GetCAChain(ctx context.Context, ref string) ([]byte, error) {
	vault, itemName, err := ParseOpRef(ref)
	if err != nil {
		return nil, err
	}
	vaultID, err := s.client.ResolveVaultID(ctx, vault)
	if err != nil {
		return nil, err
	}
	it, err := s.client.GetItem(ctx, vaultID, itemName)
	if err != nil {
		return nil, err
	}
	if it == nil {
		return nil, fmt.Errorf("CA item %q not found", ref)
	}
	chainFile, ok := findItemFile(it.Files, "chain")
	if !ok {
		return nil, fmt.Errorf("CA item %q missing chain file", ref)
	}
	chainPEM, err := s.client.ReadFile(ctx, vaultID, it.ID, chainFile.Attributes)
	if err != nil {
		return nil, fmt.Errorf("read CA chain: %w", err)
	}
	return chainPEM, nil
}

// GetLeaf loads chain and key files from a 1Password leaf item.
func (s *OpStore) GetLeaf(ctx context.Context, ref string) (*LeafBundle, error) {
	vault, itemName, err := ParseOpRef(ref)
	if err != nil {
		return nil, err
	}
	vaultID, err := s.client.ResolveVaultID(ctx, vault)
	if err != nil {
		return nil, err
	}
	it, err := s.client.GetItem(ctx, vaultID, itemName)
	if err != nil {
		return nil, err
	}
	if it == nil {
		return nil, fmt.Errorf("leaf item %q not found", ref)
	}

	chainFile, ok := findItemFile(it.Files, "chain")
	if !ok {
		return nil, fmt.Errorf("leaf item %q missing chain file", ref)
	}
	keyFile, ok := findItemFile(it.Files, "key")
	if !ok {
		return nil, fmt.Errorf("leaf item %q missing key file", ref)
	}
	chainPEM, err := s.client.ReadFile(ctx, vaultID, it.ID, chainFile.Attributes)
	if err != nil {
		return nil, fmt.Errorf("read leaf chain: %w", err)
	}
	keyPEM, err := s.client.ReadFile(ctx, vaultID, it.ID, keyFile.Attributes)
	if err != nil {
		return nil, fmt.Errorf("read leaf key: %w", err)
	}
	return &LeafBundle{
		Name:     it.Title,
		ChainPEM: chainPEM,
		KeyPEM:   keyPEM,
	}, nil
}

// PutLeaf creates a leaf Secure Note item in 1Password. Overwriting with force
// is not supported; bundles containing any CA certificate are rejected.
func (s *OpStore) PutLeaf(ctx context.Context, ref string, bundle LeafBundle, force bool) error {
	if force {
		return errors.New("--force overwrite is not supported for 1Password leaf items")
	}
	isCA, err := pki.HasCACert(bundle.ChainPEM)
	if err != nil {
		return fmt.Errorf("inspect leaf chain: %w", err)
	}
	if isCA {
		return errors.New("refusing to store CA certificate in leaf item")
	}

	vault, itemName, err := ParseOpRef(ref)
	if err != nil {
		return err
	}
	vaultID, err := s.client.ResolveVaultID(ctx, vault)
	if err != nil {
		return err
	}
	existing, err := s.client.GetItem(ctx, vaultID, itemName)
	if err != nil {
		return err
	}
	if existing != nil {
		return fmt.Errorf("%w: %s", ErrAlreadyExists, ref)
	}

	files := []onepassword.FileCreateParams{
		{Name: "chain.crt", Content: bundle.ChainPEM, SectionID: leafFileSection, FieldID: "chain"},
		{Name: "key.pem", Content: bundle.KeyPEM, SectionID: leafFileSection, FieldID: "key"},
	}

	_, err = s.client.CreateItem(ctx, onepassword.ItemCreateParams{
		Category: onepassword.ItemCategorySecureNote,
		VaultID:  vaultID,
		Title:    itemName,
		Sections: []onepassword.ItemSection{{ID: leafFileSection, Title: "Certificate"}},
		Files:    files,
	})
	if err != nil {
		return fmt.Errorf("create leaf item %q: %w", ref, err)
	}
	return nil
}

// PutSecret creates a new Login or Secure Note item in 1Password with the
// given fields. Existing items are never overwritten.
func (s *OpStore) PutSecret(ctx context.Context, ref string, bundle SecretBundle) error {
	var cat onepassword.ItemCategory
	switch bundle.Category {
	case "login":
		cat = onepassword.ItemCategoryLogin
	case "secure-note", "":
		cat = onepassword.ItemCategorySecureNote
	default:
		return fmt.Errorf("unknown secret category %q", bundle.Category)
	}
	if len(bundle.Fields) == 0 {
		return errors.New("secret bundle requires at least one field")
	}

	vault, itemName, err := ParseOpRef(ref)
	if err != nil {
		return err
	}
	vaultID, err := s.client.ResolveVaultID(ctx, vault)
	if err != nil {
		return err
	}
	existing, err := s.client.GetItem(ctx, vaultID, itemName)
	if err != nil {
		return err
	}
	if existing != nil {
		return fmt.Errorf("%w: %s", ErrAlreadyExists, ref)
	}

	fields := make([]onepassword.ItemField, 0, len(bundle.Fields))
	for _, f := range bundle.Fields {
		ft := onepassword.ItemFieldTypeText
		if f.Concealed {
			ft = onepassword.ItemFieldTypeConcealed
		}
		fields = append(fields, onepassword.ItemField{
			ID:        f.Name,
			Title:     f.Name,
			FieldType: ft,
			Value:     f.Value,
		})
	}

	_, err = s.client.CreateItem(ctx, onepassword.ItemCreateParams{
		Category: cat,
		VaultID:  vaultID,
		Title:    itemName,
		Fields:   fields,
	})
	if err != nil {
		return fmt.Errorf("create secret item %q: %w", ref, err)
	}
	return nil
}

// leafFileSection is the item section that holds the leaf chain and key files;
// the 1Password SDK requires file fields to belong to a section.
const leafFileSection = "certificate"

func findItemFile(files []onepassword.ItemFile, name string) (onepassword.ItemFile, bool) {
	for _, f := range files {
		if f.FieldID == name || f.Attributes.Name == name || strings.HasPrefix(f.Attributes.Name, name+".") {
			return f, true
		}
	}
	return onepassword.ItemFile{}, false
}

func findItemField(fields []onepassword.ItemField, name string) (string, bool) {
	for _, f := range fields {
		if f.ID == name || strings.EqualFold(f.Title, name) {
			return f.Value, true
		}
	}
	return "", false
}
