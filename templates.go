// SPDX-License-Identifier: MPL-2.0
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"go.mau.fi/util/exgjson"
	"maunium.net/go/mautrix/crypto/canonicaljson"
	"maunium.net/go/mautrix/id"
)

const placeholderRandomness = "PLCEHOLD"
const placeholderSHA256 = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
const maxPrefixLength = 12
const nonceLimit uint64 = 1 << 48

type eventTemplates struct {
	first, second                       []byte
	firstNonce, secondNonce, secondHash int
}

func makeEventTemplates(creator id.UserID, timestamp int64, content json.RawMessage) (*eventTemplates, error) {
	if !json.Valid(content) || len(bytes.TrimSpace(content)) == 0 || bytes.TrimSpace(content)[0] != '{' {
		return nil, fmt.Errorf("create event content must be a JSON object")
	}
	content, err := sjson.SetBytes(content, exgjson.Path("fi.mau.randomness"), placeholderRandomness)
	if err != nil {
		return nil, err
	}
	pdu := &CreatePDU{
		AuthEvents: []string{}, PrevEvents: []string{}, Depth: 1,
		OriginServerTS: timestamp, Sender: creator, StateKey: "",
		Type: "m.room.create", Content: content,
	}
	first, err := json.Marshal(pdu)
	if err != nil {
		return nil, err
	}
	pdu.Hashes = &Hashes{SHA256: placeholderSHA256}
	second, err := json.Marshal(pdu)
	if err != nil {
		return nil, err
	}
	first = canonicaljson.CanonicalJSONAssumeValid(first)
	second = canonicaljson.CanonicalJSONAssumeValid(second)
	t := &eventTemplates{first: first, second: second}
	if t.firstNonce, err = slotOffset(first, `content.fi\.mau\.randomness`, placeholderRandomness); err != nil {
		return nil, err
	}
	if t.secondNonce, err = slotOffset(second, `content.fi\.mau\.randomness`, placeholderRandomness); err != nil {
		return nil, err
	}
	if t.secondHash, err = slotOffset(second, "hashes.sha256", placeholderSHA256); err != nil {
		return nil, err
	}
	return t, nil
}

func slotOffset(message []byte, path, placeholder string) (int, error) {
	value := gjson.GetBytes(message, path)
	offset := value.Index + 1
	if value.Type != gjson.String || value.Str != placeholder || offset+len(placeholder) > len(message) ||
		!bytes.Equal(message[offset:offset+len(placeholder)], []byte(placeholder)) {
		return 0, fmt.Errorf("could not locate event field %s", path)
	}
	return offset, nil
}

func (t *eventTemplates) eventForNonce(nonce uint64) ([]byte, string) {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], nonce)
	encoded := base64.RawURLEncoding.EncodeToString(raw[2:])
	first, second := bytes.Clone(t.first), bytes.Clone(t.second)
	copy(first[t.firstNonce:], encoded)
	copy(second[t.secondNonce:], encoded)
	contentHash := sha256.Sum256(first)
	base64.RawStdEncoding.Encode(second[t.secondHash:t.secondHash+43], contentHash[:])
	eventHash := sha256.Sum256(second)
	return second, base64.RawURLEncoding.EncodeToString(eventHash[:])
}

func validatePrefix(prefix string) error {
	if len(prefix) > maxPrefixLength {
		return fmt.Errorf("prefix too long, must be at most %d characters", maxPrefixLength)
	}
	for i := range len(prefix) {
		if strings.IndexByte(base64URLAlphabet, prefix[i]) < 0 {
			return fmt.Errorf("invalid prefix: use only A-Z, a-z, 0-9, - and _ (without the leading !)")
		}
	}
	return nil
}

func buildKernelSource(t *eventTemplates, prefix string) (string, error) {
	if err := validatePrefix(prefix); err != nil {
		return "", err
	}
	var source strings.Builder
	writeHashTemplate(&source, "first", t.first, t.firstNonce, -1)
	writeHashTemplate(&source, "second", t.second, t.secondNonce, t.secondHash)
	var mask, value [3]uint32
	for i := range len(prefix) {
		digit := uint32(strings.IndexByte(base64URLAlphabet, prefix[i]))
		for bit := range 6 {
			pos := i*6 + bit
			shift := 31 - pos%32
			mask[pos/32] |= uint32(1) << shift
			value[pos/32] |= ((digit >> (5 - bit)) & 1) << shift
		}
	}
	for i := range mask {
		fmt.Fprintf(&source, "#define PREFIX_MASK_%d 0x%08xU\n#define PREFIX_VALUE_%d 0x%08xU\n", i, mask[i], i, value[i])
	}
	source.WriteString(kernelSource)
	return source.String(), nil
}

func writeHashTemplate(out *strings.Builder, name string, message []byte, nonceOffset, hashOffset int) {
	firstChange := nonceOffset
	if hashOffset >= 0 && hashOffset < firstChange {
		firstChange = hashOffset
	}
	skip := firstChange / sha256.BlockSize * sha256.BlockSize
	state := sha256Initial
	for offset := 0; offset < skip; offset += sha256.BlockSize {
		sha256Compress(&state, message[offset:offset+sha256.BlockSize])
	}
	paddedSize := (len(message) + 9 + 63) / 64 * 64
	padded := make([]byte, paddedSize)
	copy(padded, message)
	padded[len(message)] = 0x80
	binary.BigEndian.PutUint64(padded[len(padded)-8:], uint64(len(message))*8)
	padded = padded[skip:]
	upper := strings.ToUpper(name)
	fmt.Fprintf(out, "#define %s_BLOCKS %dU\n#define %s_NONCE_OFFSET %dU\n", upper, len(padded)/64, upper, nonceOffset-skip)
	if hashOffset >= 0 {
		fmt.Fprintf(out, "#define %s_HASH_OFFSET %dU\n", upper, hashOffset-skip)
	}
	fmt.Fprintf(out, "__constant uint %s_initial[8] = {", name)
	for _, word := range state {
		fmt.Fprintf(out, "0x%08xU,", word)
	}
	fmt.Fprintf(out, "};\n__constant uint %s_message[%d] = {", name, len(padded)/4)
	for i := 0; i < len(padded); i += 4 {
		fmt.Fprintf(out, "0x%08xU,", binary.BigEndian.Uint32(padded[i:i+4]))
	}
	out.WriteString("};\n")
}

var sha256Initial = [8]uint32{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}
var sha256Constants = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

func sha256Compress(state *[8]uint32, block []byte) {
	var w [64]uint32
	for i := range 16 {
		w[i] = binary.BigEndian.Uint32(block[i*4 : i*4+4])
	}
	for i := 16; i < 64; i++ {
		x, y := w[i-15], w[i-2]
		s0 := bits.RotateLeft32(x, -7) ^ bits.RotateLeft32(x, -18) ^ (x >> 3)
		s1 := bits.RotateLeft32(y, -17) ^ bits.RotateLeft32(y, -19) ^ (y >> 10)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	a, b, c, d, e, f, g, h := state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
	for i := range 64 {
		s1 := bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)
		ch := (e & f) ^ (^e & g)
		t1 := h + s1 + ch + sha256Constants[i] + w[i]
		s0 := bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		a, b, c, d, e, f, g, h = t1+s0+maj, a, b, c, d+t1, e, f, g
	}
	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d
	state[4] += e
	state[5] += f
	state[6] += g
	state[7] += h
}
