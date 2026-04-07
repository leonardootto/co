package database

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
)

type Message struct {
	ID         string
	PubKeyHash string
	Body       string
	Timestamp  int64
	Signature  string
	Synced     bool
}

type User struct {
	PubKeyHash string
	Username   string
	PublicKey  string
}

type UserStore interface {
	SaveUser(u *User) error
	GetUser(pubKeyHash string) (*User, error)
	ListUsers() ([]*User, error)
}

type MessageStore struct {
	db *sql.DB
}

func NewMessageStore(db *sql.DB) *MessageStore {
	return &MessageStore{db: db}
}

func (s *MessageStore) InitSchema() error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS users (
			pub_key_hash VARCHAR(255) PRIMARY KEY,
			username VARCHAR(255) NOT NULL,
			public_key TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS messages (
			id VARCHAR(255) PRIMARY KEY,
			pub_key_hash VARCHAR(255) NOT NULL,
			body TEXT NOT NULL,
			timestamp BIGINT NOT NULL,
			signature TEXT NOT NULL,
			synced BOOLEAN DEFAULT FALSE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages (timestamp)`,
	}

	for _, q := range queries {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("failed to execute query %q: %v", q, err)
		}
	}
	return nil
}

func (s *MessageStore) Save(m *Message) error {
	if m.ID == "" {
		m.ID = uuid.New().String()
	}
	if m.Timestamp == 0 {
		m.Timestamp = time.Now().Unix()
	}

	// 1. Get user to find public key
	user, err := s.GetUser(m.PubKeyHash)
	if err != nil {
		return fmt.Errorf("failed to get user: %v", err)
	}
	if user == nil {
		return fmt.Errorf("user not found: %s", m.PubKeyHash)
	}

	// 2. Verify signature
	pub, err := hex.DecodeString(user.PublicKey)
	if err != nil {
		return fmt.Errorf("invalid public key hex: %v", err)
	}

	sig, err := hex.DecodeString(m.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature hex: %v", err)
	}

	if !ed25519.Verify(pub, []byte(m.Body), sig) {
		return fmt.Errorf("invalid signature")
	}

	_, err = s.db.Exec(
		"INSERT INTO messages (id, pub_key_hash, body, timestamp, signature, synced) VALUES (?, ?, ?, ?, ?, ?)",
		m.ID, m.PubKeyHash, m.Body, m.Timestamp, m.Signature, m.Synced,
	)
	return err
}

func (s *MessageStore) List(limit int) ([]*Message, error) {
	rows, err := s.db.Query("SELECT id, pub_key_hash, body, timestamp, signature, synced FROM messages ORDER BY timestamp DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var messages []*Message
	for rows.Next() {
		m := &Message{}
		if err := rows.Scan(&m.ID, &m.PubKeyHash, &m.Body, &m.Timestamp, &m.Signature, &m.Synced); err != nil {
			return nil, err
		}
		messages = append(messages, m)
	}
	return messages, nil
}

func (s *MessageStore) MarkSynced(id string) error {
	_, err := s.db.Exec("UPDATE messages SET synced = TRUE WHERE id = ?", id)
	return err
}

func (s *MessageStore) SaveUser(u *User) error {
	_, err := s.db.Exec(
		"REPLACE INTO users (pub_key_hash, username, public_key) VALUES (?, ?, ?)",
		u.PubKeyHash, u.Username, u.PublicKey,
	)
	return err
}

func (s *MessageStore) GetUser(pubKeyHash string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow("SELECT pub_key_hash, username, public_key FROM users WHERE pub_key_hash = ?", pubKeyHash).
		Scan(&u.PubKeyHash, &u.Username, &u.PublicKey)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

func (s *MessageStore) ListUsers() ([]*User, error) {
	rows, err := s.db.Query("SELECT pub_key_hash, username, public_key FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []*User
	for rows.Next() {
		u := &User{}
		if err := rows.Scan(&u.PubKeyHash, &u.Username, &u.PublicKey); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, nil
}
