package authority

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func TestParsePublicKey(t *testing.T) {
	pub, _ := newKey(t)
	enc := base64.StdEncoding.EncodeToString(pub)
	got, err := ParsePublicKey(enc)
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("got %v err %v", got, err)
	}
	for name, bad := range map[string]string{
		"empty":    "",
		"short":    base64.StdEncoding.EncodeToString(pub[:31]),
		"long":     base64.StdEncoding.EncodeToString(append(append([]byte(nil), pub...), 0)),
		"unpadded": base64.RawStdEncoding.EncodeToString(pub),
		"url":      base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32)),
		"newline":  enc[:20] + "\n" + enc[20:],
		"space":    " " + enc,
		"not b64":  strings.Repeat("!", 44),
		"noncanon": enc[:42] + "B=", // non-zero trailing bits
	} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func pemOf(t *testing.T, typ string, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func TestParsePrivateKeyPEM(t *testing.T) {
	_, priv := newKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePrivateKeyPEM(pemOf(t, "PRIVATE KEY", der))
	if err != nil || !got.Equal(priv) {
		t.Fatalf("round trip failed: %v", err)
	}
	// The parsed key signs statements that verify.
	f := newFixture(t)
	f.approvers[0].Keys[0].Public = priv.Public().(ed25519.PublicKey)
	if _, code := one(t, f, f.now, []Signed{sign(t, got, baseStatement(), "a.json")}, nil); code != "" {
		t.Fatalf("parsed key: %s", code)
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	withHeader := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: der})
	for name, in := range map[string][]byte{
		"empty":         nil,
		"garbage":       []byte("not a pem"),
		"wrong type":    pemOf(t, "RSA PRIVATE KEY", der),
		"public type":   pemOf(t, "PUBLIC KEY", der),
		"bad der":       pemOf(t, "PRIVATE KEY", der[:len(der)-3]),
		"ecdsa":         pemOf(t, "PRIVATE KEY", ecDER),
		"headers":       withHeader,
		"trailing data": append(pemOf(t, "PRIVATE KEY", der), []byte("extra")...),
		"two blocks":    append(pemOf(t, "PRIVATE KEY", der), pemOf(t, "PRIVATE KEY", der)...),
	} {
		k, err := ParsePrivateKeyPEM(in)
		if err == nil {
			t.Errorf("%s accepted", name)
			continue
		}
		if k != nil {
			t.Errorf("%s returned a key with an error", name)
		}
		msg := err.Error()
		if strings.Contains(msg, base64.StdEncoding.EncodeToString(der)) || strings.Contains(msg, string(priv.Seed())) {
			t.Errorf("%s: error leaks key material", name)
		}
	}
	// Trailing whitespace after the block is accepted.
	if _, err := ParsePrivateKeyPEM(append(pemOf(t, "PRIVATE KEY", der), "\r\n\n"...)); err != nil {
		t.Fatalf("trailing whitespace: %v", err)
	}
}
