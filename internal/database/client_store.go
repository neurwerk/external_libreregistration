package database

import (
	"database/sql"
	"github.com/google/uuid"
	"github.com/toulibre/libreregistration/internal/models"
	"golang.org/x/crypto/bcrypt"
)

type ClientStore struct{ db *DB }

func NewClientStore(db *DB) *ClientStore { return &ClientStore{db: db} }

func (s *ClientStore) Get(id string) (*models.Client, error) {
	var c models.Client
	err := s.db.QueryRow("SELECT id, name, password_hash, access_version, default_language FROM clients WHERE id = ?", id).Scan(&c.ID, &c.Name, &c.PasswordHash, &c.AccessVersion, &c.DefaultLanguage)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *ClientStore) List() ([]models.Client, error) {
	rows, err := s.db.Query("SELECT id, name, default_language FROM clients ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []models.Client
	for rows.Next() {
		var c models.Client
		if err := rows.Scan(&c.ID, &c.Name, &c.DefaultLanguage); err != nil {
			return nil, err
		}
		clients = append(clients, c)
	}
	return clients, rows.Err()
}

func (s *ClientStore) Save(c *models.Client, password string) error {
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		c.PasswordHash = string(hash)
		c.AccessVersion = uuid.NewString()
	}
	if c.ID == "" {
		c.ID = uuid.NewString()
		_, err := s.db.Exec("INSERT INTO clients (id, name, password_hash, access_version, default_language) VALUES (?, ?, ?, ?, ?)", c.ID, c.Name, c.PasswordHash, c.AccessVersion, c.DefaultLanguage)
		return err
	}
	_, err := s.db.Exec("UPDATE clients SET name = ?, password_hash = ?, access_version = ?, default_language = ? WHERE id = ?", c.Name, c.PasswordHash, c.AccessVersion, c.DefaultLanguage, c.ID)
	return err
}
