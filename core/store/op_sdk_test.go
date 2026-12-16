package store

import (
	"strings"
	"testing"

	"github.com/1password/onepassword-sdk-go"
)

func TestMatchVaultAndItemID(t *testing.T) {
	vaults := []onepassword.VaultOverview{{ID: "v1", Title: "infra"}, {ID: "v2", Title: "dup"}, {ID: "v3", Title: "dup"}}
	items := []onepassword.ItemOverview{{ID: "i1", Title: "tls"}, {ID: "i2", Title: "dup"}, {ID: "i3", Title: "dup"}}
	matchItem := func(ref string) (string, error) { return matchItemID(items, ref) }
	matchVault := func(ref string) (string, error) { return matchVaultID(vaults, ref) }

	for _, tc := range []struct {
		name    string
		match   func(string) (string, error)
		ref     string
		want    string
		wantErr string
	}{
		{"vault by title", matchVault, "infra", "v1", ""},
		{"vault by ID", matchVault, "v3", "v3", ""},
		{"duplicate vault", matchVault, "dup", "", "2 vaults are titled"},
		{"missing vault", matchVault, "none", "", "not found"},
		{"item by title", matchItem, "tls", "i1", ""},
		{"item by ID", matchItem, "i3", "i3", ""},
		{"duplicate item", matchItem, "dup", "", "2 items are titled"},
		{"missing item", matchItem, "none", "", ""},
	} {
		got, err := tc.match(tc.ref)
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: error %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}
