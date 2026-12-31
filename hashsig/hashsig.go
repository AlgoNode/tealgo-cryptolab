// Package hashsig verifies RFC 8554 single-tree LMS signatures with
// LMS_SHA256_M32_H10 and LMOTS_SHA256_N32_W4. Signers must never reuse q.
// Experimental and not audited.
//
//tealgo:package
package hashsig

func checksum(prefix, message, sig bytes) (bytes, uint64) {
	q := Hash(sha256, prefix+FromHex("8181")+Extract(sig, 8, 32)+message)
	sum := 960
	for i := range 32 {
		v := ByteAt(q, i)
		sum = sum - (v >> 4) - (v & 15)
	}
	return q, sum
}

// Steps10 returns the number of chain hashes for budgeting. This estimate
// conveys no authentication. Verify10 always derives its own digits.
func Steps10(pk, message, sig bytes) uint64 {
	Assert(len(pk) == 56 && len(sig) == 2508 && len(message) <= 4042, "LMS widths")
	_, sum := checksum(Extract(pk, 8, 16)+Extract(sig, 0, 4), message, sig)
	// Each checksum nibble contributes 15 minus its value.
	return sum + 45 - (sum >> 8) - ((sum >> 4) & 15) - (sum & 15)
}

// Recover the LM-OTS public key from the 64 digest digits and three
// checksum digits (RFC 8554 algorithms 2 and 4b).
func candidate(prefix, message, sig bytes) bytes {
	q, sum := checksum(prefix, message, sig)
	digits := q + Extract(Itob(sum<<4), 6, 2)
	all := prefix + FromHex("8080")
	for i := range 67 {
		d := (ByteAt(digits, i/2) >> ((1 - i%2) * 4)) & 15
		base := prefix + Extract(Itob(i), 6, 2)
		x := Extract(sig, 40+32*i, 32)
		// Finish the chain from digit d through step 14. Grouping by three
		// lets us skip a whole group with one comparison.
		if d <= 2 {
			if d <= 1 {
				if d == 0 {
					x = Hash(sha256, base+FromHex("00")+x)
				}
				x = Hash(sha256, base+FromHex("01")+x)
			}
			x = Hash(sha256, base+FromHex("02")+x)
		}
		if d <= 5 {
			if d <= 4 {
				if d <= 3 {
					x = Hash(sha256, base+FromHex("03")+x)
				}
				x = Hash(sha256, base+FromHex("04")+x)
			}
			x = Hash(sha256, base+FromHex("05")+x)
		}
		if d <= 8 {
			if d <= 7 {
				if d <= 6 {
					x = Hash(sha256, base+FromHex("06")+x)
				}
				x = Hash(sha256, base+FromHex("07")+x)
			}
			x = Hash(sha256, base+FromHex("08")+x)
		}
		if d <= 11 {
			if d <= 10 {
				if d <= 9 {
					x = Hash(sha256, base+FromHex("09")+x)
				}
				x = Hash(sha256, base+FromHex("0a")+x)
			}
			x = Hash(sha256, base+FromHex("0b")+x)
		}
		if d <= 14 {
			if d <= 13 {
				if d <= 12 {
					x = Hash(sha256, base+FromHex("0c")+x)
				}
				x = Hash(sha256, base+FromHex("0d")+x)
			}
			x = Hash(sha256, base+FromHex("0e")+x)
		}
		all += x
	}
	return Hash(sha256, all)
}

// Verify10 checks the entire LMS encoding and the ten-node path. Requires
// pooled application budget. This does not parse HSS certificates.
func Verify10(pk, message, sig bytes) bool {
	Assert(len(pk) == 56 && len(sig) == 2508 && len(message) <= 4042, "LMS widths")
	Assert(Extract(pk, 0, 8) == FromHex("0000000600000003"), "LMS key type")
	Assert(ExtractUint32(sig, 4) == 3 && ExtractUint32(sig, 2184) == 6, "LMS signature type")
	q := ExtractUint32(sig, 0)
	Assert(q < 1024, "LMS index")
	id := Extract(pk, 8, 16)
	k := candidate(id+Extract(sig, 0, 4), message, sig)
	r := q + 1024
	node := Hash(sha256, id+Extract(Itob(r), 4, 4)+FromHex("8282")+k)
	for i := range 10 {
		sibling := Extract(sig, 2188+32*i, 32)
		parent := id + Extract(Itob(r/2), 4, 4) + FromHex("8383")
		if r%2 == 0 {
			node = Hash(sha256, parent+node+sibling)
		} else {
			node = Hash(sha256, parent+sibling+node)
		}
		r /= 2
	}
	return node == Extract(pk, 24, 32)
}
