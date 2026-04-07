package identity

import (
	"co/internal/database"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Identity struct {
	Username   string `json:"username"`
	PublicKey  string `json:"public_key"`  // Hex
	Hash       string `json:"hash"`        // Short hash
	PubKeyHash string `json:"pub_key_hash"` // username#hash
	private    ed25519.PrivateKey
}

// IdentityManager handles persistence and generation of user identities
type IdentityManager interface {
	GetOrCreate(username string) (*Identity, error)
	Sign(message []byte) (string, error)
	Verify(message []byte, signature string, pubKeyHex string) bool
}

type identityManager struct {
	configPath string
	store      database.UserStore
	identity   *Identity
}

// NewManager returns a new IdentityManager
func NewManager(configPath string, store database.UserStore) IdentityManager {
	return &identityManager{configPath: configPath, store: store}
}

func (m *identityManager) GetOrCreate(username string) (*Identity, error) {
	// 1. Try to load existing
	if _, err := os.Stat(m.configPath); err == nil {
		data, err := os.ReadFile(m.configPath)
		if err != nil {
			return nil, err
		}
		var id Identity
		if err := json.Unmarshal(data, &id); err != nil {
			return nil, err
		}
		m.identity = &id

		// Ensure it's in DB
		if m.store != nil {
			err := m.store.SaveUser(&database.User{
				PubKeyHash: id.PubKeyHash,
				Username:   id.Username,
				PublicKey:  id.PublicKey,
			})
			if err != nil {
				return nil, fmt.Errorf("failed to save user on reload: %v", err)
			}
		}

		return &id, nil
	}

	// 2. Generate new
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	pubHex := hex.EncodeToString(pub)
	h := sha256.Sum256([]byte(pubHex))
	shortHash := hex.EncodeToString(h[:])[:8]

	id := &Identity{
		Username:   username,
		PublicKey:  pubHex,
		Hash:       shortHash,
		PubKeyHash: username + "#" + shortHash,
		private:    priv,
	}

	// 3. Save to disk
	if err := os.MkdirAll(filepath.Dir(m.configPath), 0755); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(m.configPath, data, 0600); err != nil {
		return nil, err
	}

	// 4. Save to DB
	if m.store != nil {
		err := m.store.SaveUser(&database.User{
			PubKeyHash: id.PubKeyHash,
			Username:   id.Username,
			PublicKey:  id.PublicKey,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to save user to store: %v", err)
		}
	}

	m.identity = id
	return id, nil
}

func (m *identityManager) Sign(message []byte) (string, error) {
	if m.identity == nil || m.identity.private == nil {
		// Try to load if not loaded (or reload)
		if _, err := m.GetOrCreate(""); err != nil {
			return "", fmt.Errorf("no identity loaded: %v", err)
		}
	}
	sig := ed25519.Sign(m.identity.private, message)
	return hex.EncodeToString(sig), nil
}

func (m *identityManager) Verify(message []byte, signature string, pubKeyHex string) bool {
	sig, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	pub, err := hex.DecodeString(pubKeyHex)
	if err != nil {
		return false
	}
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, message, sig)
}
