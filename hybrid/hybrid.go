// Package hybrid verifies app actions requiring both ML-DSA-65 and
// Ed25519. Payments use pqauth.Hybrid and a separate signing domain.
// Experimental and not audited.
//
//tealgo:package
package hybrid

// Action65 binds a registered pair to the actual network, app, sender,
// nonce and digest. Consume the nonce atomically with the authorized action.
func Action65(pair bytes, nonce uint64, digest, sig, key, edSig, edKey bytes) bool {
	Assert(len(pair) == 32 && len(digest) == 32, "action widths")
	Assert(len(key) == 1952 && len(sig) == 3309 && len(edKey) == 32 && len(edSig) == 64, "hybrid widths")
	Assert(Hash(sha256, key+edKey) == pair, "unregistered keys")
	payload := global.GenesisHash + Itob(app.ID) + AddressBytes(txn.Sender) + Itob(nonce) + pair + digest
	domain := "CryptoLab/hybrid/v1"
	return VerifyEd25519Bare(domain+payload, edSig, edKey) && VerifyMLDSA(MLDSA65, payload, sig, key, domain)
}
