package main

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"image/png"
	"net/url"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

func TestTOTPRFC6238(t *testing.T) {
	cases := []struct {
		algo, key string
		ts        int64
		want      string
	}{
		{"SHA1", "12345678901234567890", 59, "94287082"},
		{"SHA1", "12345678901234567890", 1111111109, "07081804"},
		{"SHA256", "12345678901234567890123456789012", 1234567890, "91819424"},
		{"SHA512", "1234567890123456789012345678901234567890123456789012345678901234", 20000000000, "47863826"},
	}
	for _, c := range cases {
		a := &Account{Secret: base32.StdEncoding.EncodeToString([]byte(c.key)), Algo: c.algo, Digits: 8, Period: 30}
		if err := a.validate(); err != nil {
			t.Fatal(err)
		}
		got, _ := a.TOTP(time.Unix(c.ts, 0))
		if got != c.want {
			t.Errorf("%s %d: got %s want %s", c.algo, c.ts, got, c.want)
		}
	}
}

func pbBytes(num int, b []byte) []byte {
	out := []byte{byte(num<<3 | 2)}
	out = appendVarint(out, uint64(len(b)))
	return append(out, b...)
}
func pbVar(num int, v uint64) []byte { return appendVarint([]byte{byte(num << 3)}, v) }
func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func migrationLink() string {
	acc := func(secret, name, issuer string, typ uint64) []byte {
		var p []byte
		p = append(p, pbBytes(1, []byte(secret))...)
		p = append(p, pbBytes(2, []byte(name))...)
		p = append(p, pbBytes(3, []byte(issuer))...)
		p = append(p, pbVar(4, 1)...)
		p = append(p, pbVar(5, 1)...)
		p = append(p, pbVar(6, typ)...)
		return p
	}
	var payload []byte
	payload = append(payload, pbBytes(1, acc("Hello!\xde\xad\xbe\xef", "Google:eu@gmail.com", "Google", 2))...)
	payload = append(payload, pbBytes(1, acc("anothersecret", "eu@github", "GitHub", 2))...)
	payload = append(payload, pbBytes(1, acc("hotpsecret", "x", "Old", 1))...)
	payload = append(payload, pbVar(2, 1)...)
	payload = append(payload, pbVar(3, 2)...)
	payload = append(payload, pbVar(4, 0)...)
	return "otpauth-migration://offline?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))
}

func TestMigration(t *testing.T) {
	m, err := parseMigration(migrationLink())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Accounts) != 2 || len(m.Skipped) != 1 || m.BatchSize != 2 {
		t.Fatalf("unexpected: %+v", m)
	}
	if m.Accounts[0].Issuer != "Google" || m.Accounts[0].Name != "eu@gmail.com" {
		t.Errorf("label: %+v", m.Accounts[0])
	}
	if m.Accounts[0].Secret != base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("Hello!\xde\xad\xbe\xef")) {
		t.Errorf("secret mismatch")
	}
}

func TestOtpauth(t *testing.T) {
	a, err := parseOtpauth("otpauth://totp/ACME%20Co:john@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30")
	if err != nil {
		t.Fatal(err)
	}
	if a.Issuer != "ACME Co" || a.Name != "john@example.com" {
		t.Errorf("%+v", a)
	}
	b, err := parseOtpauth(otpauthURI(a))
	if err != nil || b.Secret != a.Secret || b.Issuer != a.Issuer || b.Name != a.Name {
		t.Errorf("roundtrip %+v %v", b, err)
	}
}

func TestQRImage(t *testing.T) {
	text := migrationLink()
	for _, size := range []int{300, 1800, 3000} {
		bm, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, size, size, nil)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		png.Encode(&buf, bm)
		got, err := decodeQRImage(&buf)
		if err != nil || len(got) != 1 || got[0] != text {
			t.Fatalf("size %d: %v %v", size, got, err)
		}
	}
}

func TestVault(t *testing.T) {
	vf, _ := newVaultParams()
	key := deriveKey("senha-teste-123", vf)
	d := &vaultData{Accounts: []*Account{{ID: "1", Secret: "JBSWY3DPEHPK3PXP"}}}
	if err := seal(key, vf, d); err != nil {
		t.Fatal(err)
	}
	p := t.TempDir() + "/c.json"
	if err := writeVaultFile(p, vf); err != nil {
		t.Fatal(err)
	}
	vf2, _ := readVaultFile(p)
	if _, err := open(deriveKey("errada", vf2), vf2); err != errWrongPassword {
		t.Fatal("wrong password accepted")
	}
	d2, err := open(deriveKey("senha-teste-123", vf2), vf2)
	if err != nil || d2.Accounts[0].Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatal(err)
	}
}
