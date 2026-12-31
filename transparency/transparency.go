// Package transparency verifies RFC 6962 SHA-256 inclusion and append-only
// consistency paths. A checkpoint is a trusted pair of size and root.
// Experimental and not audited.
//
//tealgo:package
package transparency

const MaxSize uint64 = 1 << 20

func node(a, b bytes) bytes {
	return Hash(sha256, FromHex("01")+a+b)
}

// Includes handles the unbalanced last subtree by skipping missing siblings.
func Includes(root bytes, size, index uint64, entry, path bytes) bool {
	Assert(len(root) == 32 && index < size && size <= MaxSize && len(entry) <= 1024, "log input")
	Assert(len(path)%32 == 0 && len(path) <= 640, "inclusion path")
	h := Hash(sha256, FromHex("00")+entry)
	i := index
	last := size - 1
	pos := 0
	for range 20 {
		if last == 0 {
			break
		}
		if i%2 == 1 {
			h = node(Extract(path, pos, 32), h)
			pos += 32
		} else if i < last {
			h = node(h, Extract(path, pos, 32))
			pos += 32
		}
		i /= 2
		last /= 2
	}
	return pos == len(path) && h == root
}

// Consistent checks that the first oldSize entries have not changed.
// A power-of-two prefix uses oldRoot as the initial complete subtree.
func Consistent(oldRoot, newRoot bytes, oldSize, newSize uint64, path bytes) bool {
	Assert(len(oldRoot) == 32 && len(newRoot) == 32, "log roots")
	Assert(oldSize > 0 && oldSize <= newSize && newSize <= MaxSize, "log sizes")
	Assert(len(path)%32 == 0 && len(path) <= 672, "consistency path")
	if oldSize == newSize {
		return len(path) == 0 && oldRoot == newRoot
	}
	i := oldSize - 1
	last := newSize - 1
	for range 20 {
		if i%2 == 0 {
			break
		}
		i /= 2
		last /= 2
	}
	pos := 0
	a := oldRoot
	if i != 0 {
		a = Extract(path, 0, 32)
		pos = 32
	}
	b := a
	for range 20 {
		if last == 0 {
			break
		}
		if i%2 == 1 {
			left := Extract(path, pos, 32)
			pos += 32
			a = node(left, a)
			b = node(left, b)
		} else if i < last {
			b = node(b, Extract(path, pos, 32))
			pos += 32
		}
		i /= 2
		last /= 2
	}
	return pos == len(path) && a == oldRoot && b == newRoot
}
