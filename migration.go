package main

import (
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
)

// Decoder for Google Authenticator export links:
// otpauth-migration://offline?data=<base64 protobuf MigrationPayload>

type pbField struct {
	num   int
	wire  int
	varint uint64
	bytes []byte
}

func readVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i] < 0x80 {
			return v, i + 1, nil
		}
	}
	return 0, 0, errors.New("varint inválido")
}

func parsePB(b []byte) ([]pbField, error) {
	var out []pbField
	for len(b) > 0 {
		key, n, err := readVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		f := pbField{num: int(key >> 3), wire: int(key & 7)}
		switch f.wire {
		case 0:
			f.varint, n, err = readVarint(b)
			if err != nil {
				return nil, err
			}
			b = b[n:]
		case 2:
			l, n, err := readVarint(b)
			if err != nil || uint64(len(b)-n) < l {
				return nil, errors.New("dados truncados")
			}
			f.bytes = b[n : n+int(l)]
			b = b[n+int(l):]
		case 1:
			if len(b) < 8 {
				return nil, errors.New("dados truncados")
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return nil, errors.New("dados truncados")
			}
			b = b[4:]
		default:
			return nil, errors.New("formato protobuf desconhecido")
		}
		out = append(out, f)
	}
	return out, nil
}

// MigrationResult holds what a single export QR contained.
type MigrationResult struct {
	Accounts   []*Account
	Skipped    []string
	BatchIndex int
	BatchSize  int
}

func parseMigration(raw string) (*MigrationResult, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "otpauth-migration" {
		return nil, errors.New("link de exportação inválido")
	}
	data := u.Query().Get("data")
	if data == "" {
		return nil, errors.New("link de exportação sem dados")
	}
	data = strings.ReplaceAll(data, " ", "+")
	var bin []byte
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if bin, err = enc.DecodeString(data); err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("dados do link corrompidos")
	}
	fields, err := parsePB(bin)
	if err != nil {
		return nil, err
	}
	res := &MigrationResult{BatchSize: 1}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.wire != 2 {
				continue
			}
			sub, err := parsePB(f.bytes)
			if err != nil {
				return nil, err
			}
			var secret []byte
			var name, issuer string
			var algo, digits, typ uint64
			for _, s := range sub {
				switch s.num {
				case 1:
					secret = s.bytes
				case 2:
					name = string(s.bytes)
				case 3:
					issuer = string(s.bytes)
				case 4:
					algo = s.varint
				case 5:
					digits = s.varint
				case 6:
					typ = s.varint
				}
			}
			label := name
			if issuer != "" {
				label = issuer + " (" + name + ")"
			}
			if typ == 1 {
				res.Skipped = append(res.Skipped, label+": tipo HOTP não suportado")
				continue
			}
			a := &Account{
				Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret),
				Issuer: issuer,
				Name:   name,
			}
			if issuer != "" && strings.HasPrefix(name, issuer+":") {
				a.Name = strings.TrimSpace(strings.TrimPrefix(name, issuer+":"))
			}
			switch algo {
			case 2:
				a.Algo = "SHA256"
			case 3:
				a.Algo = "SHA512"
			case 4:
				a.Algo = "MD5"
			default:
				a.Algo = "SHA1"
			}
			if digits == 2 {
				a.Digits = 8
			} else {
				a.Digits = 6
			}
			a.Period = 30
			if err := a.validate(); err != nil {
				res.Skipped = append(res.Skipped, label+": "+err.Error())
				continue
			}
			res.Accounts = append(res.Accounts, a)
		case 3:
			res.BatchSize = int(f.varint)
		case 4:
			res.BatchIndex = int(f.varint)
		}
	}
	return res, nil
}
