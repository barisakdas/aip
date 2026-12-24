package authority

import "encoding/hex"

// smallOrder is libsodium's ge25519_has_small_order blocklist: the points of order 1, 2, 4 and 8
// and the non-canonical encodings y = p and y = p + 1. It is compared with the sign bit cleared, so
// 14 encodings are refused in all. crypto/ed25519.Verify accepts a forged signature (S = 0 and R a
// small-order point) under each of them, and no private key has such a public half.
var smallOrder = func() [][32]byte {
	var out [][32]byte
	for _, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // y = 0, order 4
		"0100000000000000000000000000000000000000000000000000000000000000", // y = 1, identity
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p - 1, order 2
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p, non-canonical 0
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1, non-canonical 1
	} {
		var k [32]byte
		if n, err := hex.Decode(k[:], []byte(h)); err != nil || n != len(k) {
			panic("authority: bad small-order constant")
		}
		out = append(out, k)
	}
	return out
}()

// SmallOrder reports a 32-byte Ed25519 public key encoding of small order (any sign bit).
func SmallOrder(pub []byte) bool {
	if len(pub) != 32 {
		return false
	}
	var k [32]byte
	copy(k[:], pub)
	k[31] &= 0x7f
	for _, s := range smallOrder {
		if k == s {
			return true
		}
	}
	return false
}
