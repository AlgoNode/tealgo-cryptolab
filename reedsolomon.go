package cryptolab

import "encoding/binary"

// EncodeRS31 extends four canonical big-endian residues at x=1..4 to
// eight symbols. Newton interpolation is independent of the AVM parity rows.
func EncodeRS31(data []byte) ([]byte, bool) {
	if len(data) != 16 {
		return nil, false
	}
	var points []byte
	for i := range 4 {
		points = binary.BigEndian.AppendUint32(points, uint32(i+1))
		points = append(points, data[i*4:i*4+4]...)
	}
	code := append([]byte(nil), data...)
	for i := uint64(5); i <= 8; i++ {
		v, ok := Interpolate31(points, i)
		if !ok {
			return nil, false
		}
		code = binary.BigEndian.AppendUint32(code, uint32(v))
	}
	return code, true
}

// RecoverRS31 evaluates a symbol from four known-good (index,value)
// pairs encoded as big-endian uint32s. Indices start at one.
func RecoverRS31(points []byte, index uint64) (uint64, bool) {
	if len(points) != 32 || index < 1 || index > 8 {
		return 0, false
	}
	for i := 0; i < 32; i += 8 {
		x := binary.BigEndian.Uint32(points[i:])
		if x < 1 || x > 8 {
			return 0, false
		}
	}
	return Interpolate31(points, index)
}
