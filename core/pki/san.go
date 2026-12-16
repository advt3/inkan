package pki

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// dnsLabel allows underscores, which some internal host names use.
var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)

// parseSANs splits SANs into DNS names and IP addresses, rejecting anything
// that is neither.
func parseSANs(sans []string) (dnsNames []string, ips []net.IP, err error) {
	for _, san := range sans {
		if ip := net.ParseIP(san); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if !isDNSName(san) {
			return nil, nil, fmt.Errorf("invalid SAN %q: expected a DNS name or IP address", san)
		}
		dnsNames = append(dnsNames, san)
	}
	return dnsNames, ips, nil
}

// isDNSName accepts host names with an optional leading "*." wildcard. A numeric
// last label is rejected so that a mistyped IP address is not taken as a name.
func isDNSName(name string) bool {
	if len(name) > 253 {
		return false
	}
	labels := strings.Split(strings.TrimPrefix(name, "*."), ".")
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}
