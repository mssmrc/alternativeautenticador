package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

// On-disk format: the account list is encrypted with AES-256-GCM using a key
// derived from the master password with Argon2id.
type vaultFile struct {
	Version int    `json:"version"`
	KDF     string `json:"kdf"`
	Time    uint32 `json:"t"`
	Memory  uint32 `json:"m"`
	Threads uint8  `json:"p"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce"`
	Data    []byte `json:"data"`
}

type vaultData struct {
	Accounts []*Account `json:"accounts"`
}

var errWrongPassword = errors.New("senha incorreta")

func deriveKey(pw string, vf *vaultFile) []byte {
	return argon2.IDKey([]byte(pw), vf.Salt, vf.Time, vf.Memory, vf.Threads, 32)
}

func newVaultParams() (*vaultFile, error) {
	vf := &vaultFile{Version: 1, KDF: "argon2id", Time: 3, Memory: 64 * 1024, Threads: 4, Salt: make([]byte, 16)}
	_, err := rand.Read(vf.Salt)
	return vf, err
}

func seal(key []byte, vf *vaultFile, d *vaultData) error {
	plain, err := json.Marshal(d)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	vf.Nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(vf.Nonce); err != nil {
		return err
	}
	vf.Data = gcm.Seal(nil, vf.Nonce, plain, []byte("autenticador-v1"))
	return nil
}

func open(key []byte, vf *vaultFile) (*vaultData, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, vf.Nonce, vf.Data, []byte("autenticador-v1"))
	if err != nil {
		return nil, errWrongPassword
	}
	var d vaultData
	if err := json.Unmarshal(plain, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func readVaultFile(path string) (*vaultFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var vf vaultFile
	if err := json.Unmarshal(b, &vf); err != nil {
		return nil, errors.New("arquivo do cofre corrompido")
	}
	return &vf, nil
}

func writeVaultFile(path string, vf *vaultFile) error {
	b, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Keep the previous version as a backup, then write atomically.
	if _, err := os.Stat(path); err == nil {
		if old, err := os.ReadFile(path); err == nil {
			_ = os.WriteFile(path+".bak", old, 0o600)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
