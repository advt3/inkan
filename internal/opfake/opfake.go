// Package opfake is an in-memory 1Password client for tests. Wrapped in the
// real store.Router, it lets tests run the same store code as certctl.
package opfake

import (
	"context"
	"fmt"

	"github.com/1password/onepassword-sdk-go"
	"github.com/advt3/inkan/core/store"
)

// Client implements store.OpClient. A vault's ID is its name; an item's ID is
// never its title, so tests can tell the two apart.
type Client struct {
	// CreateErr, when set, makes CreateItem fail.
	CreateErr error
	// Calls counts vault lookups; every 1Password operation starts with one.
	Calls int

	items []*onepassword.Item
	files map[string][]byte
}

// New returns an empty client.
func New() *Client {
	return &Client{files: make(map[string][]byte)}
}

// Router returns a real store.Router backed by this client.
func (c *Client) Router() *store.Router {
	return store.NewRouterWithFactory(func(context.Context) (store.OpClient, error) {
		return c, nil
	})
}

// Len returns the number of stored items.
func (c *Client) Len() int {
	return len(c.items)
}

// Item returns the item at vault with the given ID or title, or nil.
func (c *Client) Item(vault, titleOrID string) *onepassword.Item {
	for _, it := range c.items {
		if it.VaultID == vault && (it.ID == titleOrID || it.Title == titleOrID) {
			return it
		}
	}
	return nil
}

// ResolveVaultID accepts any vault name.
func (c *Client) ResolveVaultID(_ context.Context, vault string) (string, error) {
	c.Calls++
	return vault, nil
}

// GetItem returns nil without an error when there is no such item.
func (c *Client) GetItem(_ context.Context, vaultID, titleOrID string) (*onepassword.Item, error) {
	return c.Item(vaultID, titleOrID), nil
}

// ReadFile returns the content of a file stored by CreateItem.
func (c *Client) ReadFile(_ context.Context, _, itemID string, attr onepassword.FileAttributes) ([]byte, error) {
	data, ok := c.files[itemID+"/"+attr.ID]
	if !ok {
		return nil, fmt.Errorf("no file %q in item %q", attr.ID, itemID)
	}
	return data, nil
}

// CreateItem stores a new item. Like 1Password, it rejects a file outside a
// declared section and accepts a title that is already used.
func (c *Client) CreateItem(_ context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error) {
	if c.CreateErr != nil {
		return onepassword.Item{}, c.CreateErr
	}
	sections := make(map[string]bool)
	for _, s := range params.Sections {
		sections[s.ID] = true
	}
	for _, f := range params.Files {
		if !sections[f.SectionID] {
			return onepassword.Item{}, fmt.Errorf("file %q is not in a declared section", f.Name)
		}
	}
	it := &onepassword.Item{
		ID:       fmt.Sprintf("item-%d", len(c.items)+1),
		Title:    params.Title,
		Category: params.Category,
		VaultID:  params.VaultID,
		Fields:   append([]onepassword.ItemField(nil), params.Fields...),
	}
	for _, f := range params.Files {
		it.Files = append(it.Files, onepassword.ItemFile{
			FieldID:    f.FieldID,
			Attributes: onepassword.FileAttributes{ID: f.FieldID, Name: f.Name},
		})
		c.files[it.ID+"/"+f.FieldID] = f.Content
	}
	c.items = append(c.items, it)
	return *it, nil
}
