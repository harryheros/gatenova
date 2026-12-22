package agent

import (
	"crypto/ed25519"
	"os"
	"testing"

	"gatenova/internal/countries"
)

// The agent's tests sign their copies of IPNova's data with a test key.
func TestMain(m *testing.M) {
	restore := countries.TrustKeys(testIPNovaKey().Public().(ed25519.PublicKey))
	code := m.Run()
	restore()
	os.Exit(code)
}
