# Security

## Report a vulnerability

[Report it privately on GitHub](https://github.com/advt3/inkan/security/advisories/new), or email [santiago.hurtado@advt3.com](mailto:santiago.hurtado@advt3.com). Please don't open a public issue. Include the version (`certctl --version`), the steps to reproduce, and what an attacker gains.

Fixes go into the latest release. Older versions are not patched.

## What inkan protects

- CA private keys are generated in memory, encrypted as PKCS#8 with a random 32-byte passphrase, and stored only in 1Password. Local paths are rejected for CA keys.
- Generated secrets are written only to 1Password. They are never printed.
- Existing 1Password items are never overwritten or deleted.
- Every leaf is verified against its full chain before it is stored.

## What it does not protect

- **The vault is the trust boundary.** The encrypted CA key and its passphrase live in the same 1Password item. Anyone who can read that item can sign certificates.
- **Leaf keys are not encrypted by inkan.** They are stored as plain PEM in 1Password, and as mode `0600` files when written locally.
- **No revocation.** There is no CRL or OCSP. To retire an intermediate, rotate it and stop trusting the old one.
- **Memory is not wiped.** Keys stay in process memory until `certctl` exits.
- **The audit CSV is a plain log.** It is not signed or tamper-evident.
