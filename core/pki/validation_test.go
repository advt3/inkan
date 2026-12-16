package pki_test

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/advt3/inkan/core/pki"
)

func TestIssuanceRejectsBadInput(t *testing.T) {
	root, err := pki.InitRootCA(pki.RootCARequest{CommonName: "root", Days: pki.MaxDays})
	if err != nil {
		t.Fatal(err)
	}
	ekus := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	inter, err := pki.IssueIntermediateCA(root.ChainPEM, root.KeyPEM, root.Password,
		pki.IntermediateCARequest{CommonName: "inter", EKUs: ekus, Days: 100})
	if err != nil {
		t.Fatal(err)
	}
	issueLeaf := func(ca *pki.IssuedCA, chain []byte, cn string, days int, sans ...string) error {
		_, err := pki.IssueLeaf(chain, ca.KeyPEM, ca.Password,
			pki.LeafRequest{Purpose: pki.PurposeServer, CommonName: cn, SANs: sans, Days: days})
		return err
	}
	check := func(name string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", name, err, want)
		}
	}

	// 106752 and 213504 wrap time.Duration to a negative and a short period.
	for _, days := range []int{pki.MaxDays + 1, 106752, 213504} {
		_, err = pki.InitRootCA(pki.RootCARequest{CommonName: "r", Days: days})
		check("root days", err, "at most")
		_, err = pki.IssueIntermediateCA(root.ChainPEM, root.KeyPEM, root.Password,
			pki.IntermediateCARequest{CommonName: "i", EKUs: ekus, Days: days})
		check("intermediate days", err, "at most")
		check("leaf days", issueLeaf(inter, inter.ChainPEM, "l", days, "a.test"), "at most")
	}

	_, err = pki.InitRootCA(pki.RootCARequest{CommonName: "  ", Days: 10})
	check("root CN", err, "common name")
	_, err = pki.IssueIntermediateCA(root.ChainPEM, root.KeyPEM, root.Password,
		pki.IntermediateCARequest{CommonName: "  ", EKUs: ekus, Days: 10})
	check("intermediate CN", err, "common name")
	check("leaf CN", issueLeaf(inter, inter.ChainPEM, "  ", 10, "a.test"), "common name")

	double := append(append([]byte{}, root.ChainPEM...), root.ChainPEM...)
	check("root as issuer", issueLeaf(root, double, "l", 10, "a.test"), "intermediate CA")

	for _, san := range []string{
		"", "  ", "https://host/x", "user@host", "fe80::1%eth0", "a..test", "-a.test",
		"a.test.", "*.", "a.*.test", "10.0.0.256", strings.Repeat("a", 64) + ".test",
	} {
		check("SAN "+san, issueLeaf(inter, inter.ChainPEM, "l", 10, san), "invalid SAN")
	}
	for _, san := range []string{"localhost", "api.example.test", "*.example.test", "my_host", "10.0.0.5", "::1"} {
		if err := issueLeaf(inter, inter.ChainPEM, "l", 10, san); err != nil {
			t.Errorf("SAN %q: %v", san, err)
		}
	}
}
