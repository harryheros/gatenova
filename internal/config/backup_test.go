package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEncryptedBackupRoundTrip(t *testing.T) {
	c := Default([]string{"eth0", "eth1"})
	c.System.Hostname = "corp-gw"

	if _, err := EncryptBackup(c, "short"); !errors.Is(err, ErrBackupPassphraseWeak) {
		t.Fatalf("expected weak passphrase error, got %v", err)
	}

	enc, err := EncryptBackup(c, "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedBackup(enc) {
		t.Fatal("expected IsEncryptedBackup to be true")
	}
	if strings.Contains(string(enc), "corp-gw") {
		t.Fatal("encrypted backup leaked plaintext hostname")
	}

	// Missing passphrase prompts clearly.
	if _, isEnc, err := DecodeBackup(enc, ""); !isEnc || !errors.Is(err, ErrBackupEncrypted) {
		t.Fatalf("expected ErrBackupEncrypted, got isEnc=%v err=%v", isEnc, err)
	}
	// Wrong passphrase fails authentication.
	if _, _, err := DecodeBackup(enc, "wrong-passphrase"); !errors.Is(err, ErrBackupWrongPass) {
		t.Fatalf("expected ErrBackupWrongPass, got %v", err)
	}
	// Right passphrase decrypts and validates.
	got, isEnc, err := DecodeBackup(enc, "correct-horse-battery")
	if err != nil || !isEnc || got.System.Hostname != "corp-gw" {
		t.Fatalf("decode failed: isEnc=%v err=%v host=%v", isEnc, err, got)
	}

	// Plain JSON still decodes cleanly.
	plain, _ := json.Marshal(c)
	gotPlain, isEnc, err := DecodeBackup(plain, "")
	if err != nil || isEnc || gotPlain.System.Hostname != "corp-gw" {
		t.Fatalf("plain decode failed: isEnc=%v err=%v", isEnc, err)
	}
}
