package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxAPITokens = 32
	tokenPrefix  = "gn_"
)

// APIToken is one bearer token for automated API access and metrics scraping.
// Only the SHA-256 hash is stored on disk; the secret is returned once at creation.
type APIToken struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Role     string     `json:"role"` // RoleViewer or RoleAdmin
	Prefix   string     `json:"prefix"`
	Owner    string     `json:"owner"`
	Created  time.Time  `json:"created"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Hash     string     `json:"hash,omitempty"`
}

type tokenStore struct {
	path   string
	mu     sync.Mutex
	tokens []APIToken
}

func newTokenStore(dir string) *tokenStore {
	ts := &tokenStore{}
	if dir != "" {
		ts.path = filepath.Join(dir, "tokens.json")
		ts.load()
	}
	return ts
}

func (ts *tokenStore) load() {
	b, err := os.ReadFile(ts.path)
	if err != nil {
		return
	}
	var list []APIToken
	if json.Unmarshal(b, &list) == nil {
		ts.tokens = list
	}
}

func (ts *tokenStore) saveLocked() error {
	if ts.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(ts.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(ts.tokens, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSync(ts.path, append(b, '\n'), 0o600)
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Create generates a new API token and returns its metadata and one-time plaintext value.
func (ts *tokenStore) Create(name, role, owner string) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return APIToken{}, "", errors.New("Token name must be between 1 and 64 characters.")
	}
	if role != RoleAdmin && role != RoleViewer {
		return APIToken{}, "", errors.New("Role must be admin or viewer.")
	}
	var rawBytes [32]byte
	if _, err := rand.Read(rawBytes[:]); err != nil {
		return APIToken{}, "", err
	}
	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return APIToken{}, "", err
	}
	secret := tokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes[:])
	item := APIToken{
		ID:      "tok_" + hex.EncodeToString(idBytes[:]),
		Name:    name,
		Role:    role,
		Prefix:  secret[:11],
		Owner:   owner,
		Created: time.Now().UTC(),
		Hash:    hashToken(secret),
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	if len(ts.tokens) >= maxAPITokens {
		return APIToken{}, "", fmt.Errorf("At most %d API tokens can be active at once.", maxAPITokens)
	}
	for _, t := range ts.tokens {
		if strings.EqualFold(t.Name, name) {
			return APIToken{}, "", errors.New("A token with that name already exists.")
		}
	}
	ts.tokens = append(ts.tokens, item)
	if err := ts.saveLocked(); err != nil {
		ts.tokens = ts.tokens[:len(ts.tokens)-1]
		return APIToken{}, "", err
	}
	out := item
	out.Hash = ""
	return out, secret, nil
}

// List returns all active tokens with hashes stripped.
func (ts *tokenStore) List() []APIToken {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]APIToken, len(ts.tokens))
	for i, t := range ts.tokens {
		t.Hash = ""
		out[i] = t
	}
	return out
}

// Revoke removes a token by ID.
func (ts *tokenStore) Revoke(id string) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	idx := slices.IndexFunc(ts.tokens, func(t APIToken) bool { return t.ID == id })
	if idx < 0 {
		return "", errors.New("Token not found.")
	}
	name := ts.tokens[idx].Name
	prev := slices.Clone(ts.tokens)
	ts.tokens = slices.Delete(ts.tokens, idx, idx+1)
	if err := ts.saveLocked(); err != nil {
		ts.tokens = prev
		return "", err
	}
	return name, nil
}

// Verify checks a bearer secret and returns the synthetic Account if valid.
func (ts *tokenStore) Verify(raw string) (Account, bool) {
	if !strings.HasPrefix(raw, tokenPrefix) || len(raw) < 20 {
		return Account{}, false
	}
	h := hashToken(raw)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for i := range ts.tokens {
		if ts.tokens[i].Hash == h {
			now := time.Now().UTC()
			// Persist last_used at most once per 5 minutes to avoid flash wear.
			needSave := ts.tokens[i].LastUsed == nil || now.Sub(*ts.tokens[i].LastUsed) >= 5*time.Minute
			ts.tokens[i].LastUsed = &now
			if needSave {
				_ = ts.saveLocked()
			}
			return Account{
				Name: "token:" + ts.tokens[i].Name,
				Role: ts.tokens[i].Role,
			}, true
		}
	}
	return Account{}, false
}
