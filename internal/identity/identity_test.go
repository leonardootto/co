package identity

import (
	"co/internal/database"
	"os"
	"path/filepath"
	"testing"
)

type mockUserStore struct {
	savedUser *database.User
}

func (m *mockUserStore) SaveUser(u *database.User) error {
	m.savedUser = u
	return nil
}

func (m *mockUserStore) GetUser(pubKeyHash string) (*database.User, error) {
	return nil, nil
}

func (m *mockUserStore) ListUsers() ([]*database.User, error) {
	return nil, nil
}

func TestGetOrCreate_InitialGeneration(t *testing.T) {
	// Create a temporary directory for config files
	tempDir, err := os.MkdirTemp("", "co-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	configPath := filepath.Join(tempDir, "identity.json")
	store := &mockUserStore{}
	manager := NewManager(configPath, store)

	username := "alice"
	id, err := manager.GetOrCreate(username)

	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	if id.Username != username {
		t.Errorf("expected username %s, got %s", username, id.Username)
	}

	if len(id.PublicKey) == 0 {
		t.Error("expected a public key to be generated")
	}

	if len(id.Hash) != 8 {
		t.Errorf("expected 8-character hash, got length %d", len(id.Hash))
	}

	expectedPubKeyHash := username + "#" + id.Hash
	if id.PubKeyHash != expectedPubKeyHash {
		t.Errorf("expected PubKeyHash %s, got %s", expectedPubKeyHash, id.PubKeyHash)
	}

	// Verify it was saved to the store
	if store.savedUser == nil {
		t.Error("expected user to be saved to UserStore")
	} else if store.savedUser.PubKeyHash != id.PubKeyHash {
		t.Errorf("expected saved PubKeyHash %s, got %s", id.PubKeyHash, store.savedUser.PubKeyHash)
	}

	// Verify file was created
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		t.Errorf("expected config file at %s, but it doesn't exist", configPath)
	}
}

func TestGetOrCreate_Persistence(t *testing.T) {
	tempDir, _ := os.MkdirTemp("", "co-test-*")
	defer os.RemoveAll(tempDir)
	configPath := filepath.Join(tempDir, "identity.json")

	// 1. First run generates
	store1 := &mockUserStore{}
	manager1 := NewManager(configPath, store1)
	id1, _ := manager1.GetOrCreate("alice")

	// 2. Second run loads
	store2 := &mockUserStore{}
	manager2 := NewManager(configPath, store2)
	id2, err := manager2.GetOrCreate("alice")

	if err != nil {
		t.Fatal(err)
	}

	if id1.PublicKey != id2.PublicKey {
		t.Error("expected same public key on reload")
	}

	if id1.Hash != id2.Hash {
		t.Error("expected same hash on reload")
	}

	if store2.savedUser == nil {
		t.Error("expected user to be saved to UserStore even on reload")
	}
}

func TestSignAndVerify(t *testing.T) {
	tempDir, _ := os.MkdirTemp("", "co-test-*")
	defer os.RemoveAll(tempDir)
	configPath := filepath.Join(tempDir, "identity.json")

	store := &mockUserStore{}
	manager := NewManager(configPath, store)
	id, _ := manager.GetOrCreate("alice")

	msg := []byte("hello world")
	sig, err := manager.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}

	if !manager.Verify(msg, sig, id.PublicKey) {
		t.Error("signature verification failed")
	}

	if manager.Verify([]byte("hacker"), sig, id.PublicKey) {
		t.Error("signature should fail for different message")
	}
}
