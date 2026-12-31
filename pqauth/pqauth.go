// Package pqauth verifies owner signatures on payments and app actions. The caller
// pins all public keys and enforces transaction type and spending policy.
// Experimental and not audited.
//
//tealgo:package
package pqauth

func Pay44(id, sig, key bytes) bool {
	Assert(len(id) == 32 && len(key) == 1312 && len(sig) == 2420, "ML-DSA-44 widths")
	return VerifyMLDSA(MLDSA44, id, sig, key, "CryptoLab/pay/v1")
}

func Pay65(id, sig, key bytes) bool {
	Assert(len(id) == 32 && len(key) == 1952 && len(sig) == 3309, "ML-DSA-65 widths")
	return VerifyMLDSA(MLDSA65, id, sig, key, "CryptoLab/pay/v1")
}

func Hybrid(id, sig, key, edSig, edKey bytes) bool {
	Assert(len(edKey) == 32 && len(edSig) == 64, "Ed25519 widths")
	return Pay65(id, sig, key) && VerifyEd25519Bare("CryptoLab/pay/v1"+id, edSig, edKey)
}

// owner checks a one-byte owner index and a raw ML-DSA-65 public key.
func owner(id, owners, indexed, sig bytes) bytes {
	Assert(len(indexed) == 1953, "indexed key")
	i := ByteAt(indexed, 0)
	Assert(i < len(owners)/32, "owner index")
	key := Extract(indexed, 1, 1952)
	digest := Hash(sha256, key)
	Assert(Extract(owners, 32*i, 32) == digest && Pay65(id, sig, key), "owner signature")
	return digest
}

// Quorum65 accepts exactly m distinct owners, for 1 <= m <= 3. Owners
// contains up to 128 concatenated key digests. Pad unused pairs with empty bytes.
func Quorum65(id, owners bytes, m uint64, a, sa, b, sb, c, sc bytes) bool {
	Assert(len(owners)%32 == 0 && m >= 1 && m <= 3 && m <= len(owners)/32, "quorum")
	one := owner(id, owners, a, sa)
	if m == 1 {
		return len(b)+len(sb)+len(c)+len(sc) == 0
	}
	two := owner(id, owners, b, sb)
	Assert(one != two, "duplicate owner")
	if m == 2 {
		return len(c)+len(sc) == 0
	}
	three := owner(id, owners, c, sc)
	return three != one && three != two
}

// Action65 binds a 32-byte action digest to a network, app, sender and
// nonce. The caller must pass the current app ID, pin the key and consume the nonce on success.
func Action65(appID, nonce uint64, digest, sig, key bytes) bool {
	Assert(len(digest) == 32 && len(key) == 1952 && len(sig) == 3309, "action widths")
	payload := global.GenesisHash + Itob(appID) + AddressBytes(txn.Sender) + Itob(nonce) + digest
	return VerifyMLDSA(MLDSA65, payload, sig, key, "CryptoLab/action/v1")
}
