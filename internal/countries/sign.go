package countries

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"sync"
)

// SigName is IPNova's signature of SHA256SUMS on its data branch: Ed25519
// over the file's exact bytes, in base64. GateNova trusts country lists
// only through it, so no copy of the data branch (a CDN, a mirror, the
// download from GitHub) can change them unnoticed.
const SigName = "SHA256SUMS.sig"

// keyFiles are IPNova's public keys (PEM); more than one lets IPNova
// change keys without a GateNova that cannot follow.
//
//go:embed keys/*.pub
var keyFiles embed.FS

var (
	keysMu  sync.RWMutex
	trusted = loadKeys()
)

func loadKeys() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	names, _ := fs.Glob(keyFiles, "keys/*.pub")
	for _, n := range names {
		b, err := keyFiles.ReadFile(n)
		if err != nil {
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			continue
		}
		if k, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
			if pk, ok := k.(ed25519.PublicKey); ok {
				out = append(out, pk)
			}
		}
	}
	return out
}

var (
	ErrNoSignature  = errors.New("IPNova's signature of SHA256SUMS is missing")
	ErrBadSignature = errors.New("SHA256SUMS is not signed by IPNova")
)

// VerifySums checks sig (the contents of SigName) against sums (the
// contents of SHA256SUMS).
func VerifySums(sums, sig []byte) error {
	sig = bytes.TrimSpace(sig)
	if len(sig) == 0 {
		return ErrNoSignature
	}
	raw, err := base64.StdEncoding.DecodeString(string(sig))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	keysMu.RLock()
	defer keysMu.RUnlock()
	for _, k := range trusted {
		if ed25519.Verify(k, sums, raw) {
			return nil
		}
	}
	return ErrBadSignature
}

// TrustKeys replaces the trusted keys until the returned function is
// called. For tests.
func TrustKeys(keys ...ed25519.PublicKey) func() {
	keysMu.Lock()
	saved := trusted
	trusted = keys
	keysMu.Unlock()
	return func() {
		keysMu.Lock()
		trusted = saved
		keysMu.Unlock()
	}
}
