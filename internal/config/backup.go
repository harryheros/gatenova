package config

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/pbkdf2"
)

const (
	backupFormatVersion = 1
	backupKDF           = "pbkdf2-sha256"
	backupCipher        = "aes-256-gcm"
	backupIterations    = 600_000
	backupAAD           = "gatenova-backup-v1"
	MinBackupPassphrase = 8
)

var (
	ErrBackupEncrypted      = errors.New("backup is encrypted; passphrase required")
	ErrBackupWrongPass      = errors.New("incorrect passphrase or corrupted backup file")
	ErrBackupPassphraseWeak = errors.New("passphrase must be at least 8 characters")
)

type encryptedBackup struct {
	Version    int    `json:"gatenova_backup"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Cipher     string `json:"cipher"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// IsEncryptedBackup reports whether raw looks like an encrypted GateNova backup envelope.
func IsEncryptedBackup(raw []byte) bool {
	var probe struct {
		Version int `json:"gatenova_backup"`
	}
	return json.Unmarshal(raw, &probe) == nil && probe.Version > 0
}

// EncryptBackup serializes c as JSON and encrypts it with AES-256-GCM using a
// key derived from passphrase via PBKDF2-HMAC-SHA256.
func EncryptBackup(c *Config, passphrase string) ([]byte, error) {
	if len(passphrase) < MinBackupPassphrase {
		return nil, ErrBackupPassphraseWeak
	}
	plain, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	plain = append(plain, '\n')
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := pbkdf2.Key([]byte(passphrase), salt, backupIterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, []byte(backupAAD))
	env := encryptedBackup{
		Version:    backupFormatVersion,
		KDF:        backupKDF,
		Iterations: backupIterations,
		Cipher:     backupCipher,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// DecodeBackup decodes either a plain JSON configuration or an encrypted
// GateNova backup envelope (when passphrase is provided).
func DecodeBackup(raw []byte, passphrase string) (cfg *Config, encrypted bool, err error) {
	plain := raw
	if IsEncryptedBackup(raw) {
		encrypted = true
		if passphrase == "" {
			return nil, true, ErrBackupEncrypted
		}
		var env encryptedBackup
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, true, ErrBackupWrongPass
		}
		if env.Version != backupFormatVersion || env.KDF != backupKDF || env.Cipher != backupCipher ||
			env.Iterations < 100_000 || env.Iterations > 2_000_000 {
			return nil, true, errors.New("unsupported backup encryption format")
		}
		salt, err1 := base64.StdEncoding.DecodeString(env.Salt)
		nonce, err2 := base64.StdEncoding.DecodeString(env.Nonce)
		ct, err3 := base64.StdEncoding.DecodeString(env.Ciphertext)
		if err1 != nil || err2 != nil || err3 != nil || len(salt) < 16 {
			return nil, true, ErrBackupWrongPass
		}
		key := pbkdf2.Key([]byte(passphrase), salt, env.Iterations, 32, sha256.New)
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, true, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, true, err
		}
		if len(nonce) != gcm.NonceSize() {
			return nil, true, ErrBackupWrongPass
		}
		plain, err = gcm.Open(nil, nonce, ct, []byte(backupAAD))
		if err != nil {
			return nil, true, ErrBackupWrongPass
		}
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, encrypted, fmt.Errorf("invalid configuration JSON: %w", err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return nil, encrypted, err
	}
	return &c, encrypted, nil
}
