package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Account is one 2FA entry stored in the vault.
type Account struct {
	ID      string `json:"id"`
	Issuer  string `json:"issuer"`
	Name    string `json:"name"`
	Secret  string `json:"secret"` // base32, no padding
	Algo    string `json:"algo"`   // SHA1, SHA256, SHA512, MD5
	Digits  int    `json:"digits"`
	Period  int    `json:"period"`
	Created int64  `json:"created"`
}

func normalizeSecret(s string) (string, []byte, error) {
	s = strings.ToUpper(strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s))
	s = strings.TrimRight(s, "=")
	if s == "" {
		return "", nil, errors.New("chave vazia")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(key) == 0 {
		return "", nil, errors.New("chave inválida (deve estar em base32: letras A-Z e números 2-7)")
	}
	return s, key, nil
}

func (a *Account) validate() error {
	sec, _, err := normalizeSecret(a.Secret)
	if err != nil {
		return err
	}
	a.Secret = sec
	a.Algo = strings.ToUpper(strings.TrimSpace(a.Algo))
	if a.Algo == "" {
		a.Algo = "SHA1"
	}
	switch a.Algo {
	case "SHA1", "SHA256", "SHA512", "MD5":
	default:
		return fmt.Errorf("algoritmo não suportado: %s", a.Algo)
	}
	if a.Digits == 0 {
		a.Digits = 6
	}
	if a.Digits < 6 || a.Digits > 8 {
		return errors.New("número de dígitos deve ser 6, 7 ou 8")
	}
	if a.Period == 0 {
		a.Period = 30
	}
	if a.Period < 10 || a.Period > 300 {
		return errors.New("período inválido")
	}
	a.Issuer = strings.TrimSpace(a.Issuer)
	a.Name = strings.TrimSpace(a.Name)
	if a.Issuer == "" && a.Name == "" {
		a.Name = "Sem nome"
	}
	return nil
}

func hotp(key []byte, counter uint64, digits int, algo string) string {
	var h func() hash.Hash
	switch algo {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	case "MD5":
		h = md5.New
	default:
		h = sha1.New
	}
	mac := hmac.New(h, key)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// TOTP returns the current code and the seconds left in its window.
func (a *Account) TOTP(now time.Time) (string, int) {
	_, key, err := normalizeSecret(a.Secret)
	if err != nil {
		return "erro", 0
	}
	t := now.Unix()
	p := int64(a.Period)
	return hotp(key, uint64(t/p), a.Digits, a.Algo), int(p - t%p)
}

// parseOtpauth parses an otpauth://totp/... URI.
func parseOtpauth(raw string) (*Account, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "otpauth" {
		return nil, errors.New("link otpauth inválido")
	}
	if strings.ToLower(u.Host) != "totp" {
		return nil, fmt.Errorf("tipo %q não suportado (só TOTP)", u.Host)
	}
	label := strings.TrimPrefix(u.Path, "/")
	q := u.Query()
	a := &Account{Secret: q.Get("secret"), Issuer: q.Get("issuer"), Algo: q.Get("algorithm")}
	if i := strings.Index(label, ":"); i >= 0 {
		if a.Issuer == "" {
			a.Issuer = label[:i]
		}
		a.Name = strings.TrimSpace(label[i+1:])
	} else {
		a.Name = label
	}
	if d := q.Get("digits"); d != "" {
		a.Digits, _ = strconv.Atoi(d)
	}
	if p := q.Get("period"); p != "" {
		a.Period, _ = strconv.Atoi(p)
	}
	return a, a.validate()
}
