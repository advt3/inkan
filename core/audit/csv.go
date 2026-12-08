package audit

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Header is the fixed CSV column header for issued-certs.csv.
var Header = []string{
	"serial",
	"device_id",
	"sha256_fingerprint",
	"issuer_serial",
	"not_after",
	"issued_at",
}

// Entry represents a single issued certificate audit record.
type Entry struct {
	Serial            string
	DeviceID          string
	SHA256Fingerprint string
	IssuerSerial      string
	NotAfter          time.Time
	IssuedAt          time.Time
}

// NewEntry builds an Entry from a leaf certificate, its issuer, and issuance time.
func NewEntry(leaf, issuer *x509.Certificate, deviceID string, issuedAt time.Time) Entry {
	sum := sha256.Sum256(leaf.Raw)
	return Entry{
		Serial:            strings.ToLower(leaf.SerialNumber.Text(16)),
		DeviceID:          deviceID,
		SHA256Fingerprint: hex.EncodeToString(sum[:]),
		IssuerSerial:      strings.ToLower(issuer.SerialNumber.Text(16)),
		NotAfter:          leaf.NotAfter.UTC(),
		IssuedAt:          issuedAt.UTC(),
	}
}

// Sink records issued certificate audit entries.
type Sink interface {
	Record(entry Entry) error
}

// CSVSink appends audit entries to a CSV file.
type CSVSink struct {
	Path string
}

// Record appends entry to the CSV file, writing the header if the file is new or empty.
func (s *CSVSink) Record(entry Entry) error {
	if s.Path == "" {
		return fmt.Errorf("append audit for serial %s: CSV path is required", entry.Serial)
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return fmt.Errorf("append audit for serial %s: %w", entry.Serial, err)
	}
	info, err := os.Stat(s.Path)
	needHeader := os.IsNotExist(err) || (err == nil && info.Size() == 0)

	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("append audit for serial %s: %w", entry.Serial, err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if needHeader {
		if err := w.Write(Header); err != nil {
			return fmt.Errorf("append audit for serial %s: %w", entry.Serial, err)
		}
	}
	row := []string{
		entry.Serial,
		entry.DeviceID,
		entry.SHA256Fingerprint,
		entry.IssuerSerial,
		entry.NotAfter.UTC().Format(time.RFC3339),
		entry.IssuedAt.UTC().Format(time.RFC3339),
	}
	if err := w.Write(row); err != nil {
		return fmt.Errorf("append audit for serial %s: %w", entry.Serial, err)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return fmt.Errorf("append audit for serial %s: %w", entry.Serial, err)
	}
	return nil
}
