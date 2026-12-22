package countries

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io/fs"
	"strings"
	"testing"
)

// testKey signs in tests; it is never shipped (TestShippedKeys).
func testKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte("gatenova test key, not for use!!"))
}

// SignForTest signs sums as IPNova's workflow does: Ed25519, base64.
func signForTest(k ed25519.PrivateKey, sums []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(k, sums)) + "\n")
}

// SHA256SUMS is trusted only with a signature by a key GateNova carries.
func TestVerifySums(t *testing.T) {
	k := testKey()
	defer TrustKeys(k.Public().(ed25519.PublicKey))()
	sums := []byte("abc  meta.json\n")
	if err := VerifySums(sums, signForTest(k, sums)); err != nil {
		t.Fatalf("good signature: %v", err)
	}
	for name, tc := range map[string]struct{ sums, sig []byte }{
		"changed sums": {[]byte("abd  meta.json\n"), signForTest(k, sums)},
		"no signature": {sums, nil},
		"not base64":   {sums, []byte("!!!")},
		"short":        {sums, []byte(base64.StdEncoding.EncodeToString([]byte("short")))},
		"other key":    {sums, signForTest(ed25519.NewKeyFromSeed(make([]byte, 32)), sums)},
	} {
		if err := VerifySums(tc.sums, tc.sig); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Several keys, for a change of key: any one will do.
	other := ed25519.NewKeyFromSeed(make([]byte, 32))
	defer TrustKeys(other.Public().(ed25519.PublicKey), k.Public().(ed25519.PublicKey))()
	if err := VerifySums(sums, signForTest(k, sums)); err != nil {
		t.Errorf("second key: %v", err)
	}
}

// devKeys were used while the feature was built, never to sign lists.
var devKeys = []string{
	"MCowBQYDK2VwAyEAEArEVpw5AOTcFB4aWgCqhbzsTmAXQdeqwoUwoEmz5lc=",
}

// The shipped keys parse, and none is a key from tests or development.
func TestShippedKeys(t *testing.T) {
	names, err := fs.Glob(keyFiles, "keys/*.pub")
	if err != nil || len(names) == 0 {
		t.Fatalf("no keys shipped: %v", err)
	}
	if len(loadKeys()) != len(names) {
		t.Fatalf("%d key files, %d keys", len(names), len(loadKeys()))
	}
	test, _ := x509.MarshalPKIXPublicKey(testKey().Public())
	forbidden := append([]string{base64.StdEncoding.EncodeToString(test)}, devKeys...)
	for _, n := range names {
		b, _ := keyFiles.ReadFile(n)
		blk, _ := pem.Decode(b)
		if blk == nil {
			t.Fatalf("%s: not PEM", n)
		}
		enc := base64.StdEncoding.EncodeToString(blk.Bytes)
		for _, f := range forbidden {
			if strings.TrimSpace(enc) == f {
				t.Errorf("%s is a test or development key", n)
			}
		}
	}
}
