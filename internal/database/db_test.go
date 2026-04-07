package database

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/mattn/go-sqlite3"
)

func setupTestDB(t *testing.T) (*sql.DB, func()) {
	dsn := os.Getenv("DOLT_TEST_DSN")
	var db *sql.DB
	var err error

	if dsn == "" {
		// Use SQLite in-memory for testing if no DSN is provided
		db, err = sql.Open("sqlite3", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
	} else {
		db, err = sql.Open("mysql", dsn)
		if err != nil {
			t.Fatal(err)
		}
	}

	return db, func() {
		db.Close()
	}
}

func TestMessageStore_SaveInvalidSignature(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	store := NewMessageStore(db)
	store.InitSchema()

	// 1. Create a user
	user := &User{
		PubKeyHash: "alice#1234",
		Username:   "alice",
		PublicKey:  "fake-pub-key",
	}
	store.SaveUser(user)

	// 2. Try to save message with invalid signature
	msg := &Message{
		PubKeyHash: user.PubKeyHash,
		Body:       "hello world",
		Signature:  "invalid-signature",
	}

	// RED: This should fail if we implement signature verification
	err := store.Save(msg)
	if err == nil {
		t.Error("expected error when saving message with invalid signature, got nil")
	}
}

func TestMessageStore_SaveAndList(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	store := NewMessageStore(db)
	
	// Ensure schema exists
	if err := store.InitSchema(); err != nil {
		t.Fatalf("failed to init schema: %v", err)
	}

	// 0. Setup a real identity for valid signature
	pub, priv, _ := ed25519.GenerateKey(nil)
	pubHex := hex.EncodeToString(pub)
	pubKeyHash := "alice#1234"
	
	store.SaveUser(&User{
		PubKeyHash: pubKeyHash,
		Username:   "alice",
		PublicKey:  pubHex,
	})

	body := "hello dolt"
	sig := ed25519.Sign(priv, []byte(body))
	sigHex := hex.EncodeToString(sig)

	msg := &Message{
		PubKeyHash: pubKeyHash,
		Body:       body,
		Timestamp:  time.Now().Unix(),
		Signature:  sigHex,
	}

	if err := store.Save(msg); err != nil {
		t.Fatalf("failed to save message: %v", err)
	}

	messages, err := store.List(10)
	if err != nil {
		t.Fatalf("failed to list messages: %v", err)
	}

	if len(messages) == 0 {
		t.Fatal("expected at least one message")
	}

	found := false
	for _, m := range messages {
		if m.Body == "hello dolt" {
			found = true
			break
		}
	}

	if !found {
		t.Error("saved message not found in list")
	}
}

func TestMessageStore_UserManagement(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()

	store := NewMessageStore(db)
	store.InitSchema()

	user := &User{
		PubKeyHash: "bob#5678",
		Username:   "bob",
		PublicKey:  "hex-pub-key",
	}

	if err := store.SaveUser(user); err != nil {
		t.Fatalf("failed to save user: %v", err)
	}

	got, err := store.GetUser(user.PubKeyHash)
	if err != nil {
		t.Fatalf("failed to get user: %v", err)
	}

	if got == nil {
		t.Fatal("expected user to be found, got nil")
	}

	if got.Username != user.Username {
		t.Errorf("expected username %s, got %s", user.Username, got.Username)
	}
}
