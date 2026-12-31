// Package merkle checks ordered SHA-256 paths. Siblings are 32 bytes each,
// bottom first. Index bit zero picks the direction at the leaf.
// Experimental and not audited.
//
//tealgo:package
package merkle

// Leaf separates values from internal nodes. The indexed table uses its
// own leaf format and calls Root with an already hashed leaf.
func Leaf(value bytes) bytes {
	return Hash(sha256, FromHex("00000004")+value)
}

// Root accepts fixed depths 8, 12, 16 and 20. The caller must pin the depth
// for its application. A whole call that checks a 32-byte value costs up to 523,
// 727, 930 and 1,112 units on AVM 13 for these depths, and 298, 402, 505 and 587
// on AVM 14. So AVM 13 needs more than the 700 units of one call from depth 12 on.
func Root(node bytes, index uint64, path bytes) bytes {
	Assert(len(node) == 32, "node width")
	n := len(path)
	if n != 640 {
		Assert(n == 256 || n == 384 || n == 512, "path width")
	}
	Assert(index < (1<<(n/32)), "leaf index")
	if GetBit(index, 0) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 0, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 0, 32)+node)
	}
	if GetBit(index, 1) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 32, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 32, 32)+node)
	}
	if GetBit(index, 2) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 64, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 64, 32)+node)
	}
	if GetBit(index, 3) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 96, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 96, 32)+node)
	}
	if GetBit(index, 4) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 128, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 128, 32)+node)
	}
	if GetBit(index, 5) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 160, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 160, 32)+node)
	}
	if GetBit(index, 6) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 192, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 192, 32)+node)
	}
	if GetBit(index, 7) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 224, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 224, 32)+node)
	}
	if n == 256 {
		return node
	}
	if GetBit(index, 8) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 256, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 256, 32)+node)
	}
	if GetBit(index, 9) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 288, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 288, 32)+node)
	}
	if GetBit(index, 10) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 320, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 320, 32)+node)
	}
	if GetBit(index, 11) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 352, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 352, 32)+node)
	}
	if n == 384 {
		return node
	}
	if GetBit(index, 12) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 384, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 384, 32)+node)
	}
	if GetBit(index, 13) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 416, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 416, 32)+node)
	}
	if GetBit(index, 14) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 448, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 448, 32)+node)
	}
	if GetBit(index, 15) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 480, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 480, 32)+node)
	}
	if n == 512 {
		return node
	}
	if GetBit(index, 16) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 512, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 512, 32)+node)
	}
	if GetBit(index, 17) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 544, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 544, 32)+node)
	}
	if GetBit(index, 18) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 576, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 576, 32)+node)
	}
	if GetBit(index, 19) == 0 {
		node = Hash(sha256, FromHex("00000005")+node+Extract(path, 608, 32))
	} else {
		node = Hash(sha256, FromHex("00000005")+Extract(path, 608, 32)+node)
	}
	return node
}

// Verify binds an ordinary value to a tree of a trusted height.
func Verify(root bytes, depth, index uint64, value, path bytes) bool {
	Assert(depth <= 20 && len(path) == depth*32, "wrong tree depth")
	return Root(Leaf(value), index, path) == root
}
