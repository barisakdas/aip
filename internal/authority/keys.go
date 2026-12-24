package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
)

// ParsePublicKey decodes canonical standard padded base64 of exactly 32 raw
// bytes. Whitespace and non-canonical encodings are refused.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != b64 {
		return nil, errors.New("authority: public key is not canonical base64")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("authority: public key is not 32 bytes")
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivateKeyPEM reads one PKCS#8 "PRIVATE KEY" block holding an Ed25519
// key. Error strings are fixed so no key material can leak through them.
func ParsePrivateKeyPEM(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return nil, errors.New("authority: expected one PKCS#8 PRIVATE KEY PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("authority: unexpected data after PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("authority: invalid PKCS#8 private key")
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("authority: private key is not ed25519")
	}
	return priv, nil
}
