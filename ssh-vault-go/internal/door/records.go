package door

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// MaxRecord is the largest plaintext in one record (one "packet" in the
// three-hole sense).
const MaxRecord = 16 * 1024

const (
	proofLen    = 16
	recHeader   = 2 + proofLen
	recOverhead = recHeader + chacha20poly1305.Overhead
)

// ErrProof means a record failed its proof: altered, repeated, dropped,
// out of order, or made with the wrong holes. The session closes.
var ErrProof = errors.New("a packet failed its three-hole proof")

// chain is hole 3 for one direction: a BIP32-style chain. For record i,
// HMAC-SHA512(chain code, i) gives 512 bits; the left 256 are the record's
// packet key and the right 256 the next chain code. Each is wiped once used.
type chain struct {
	code [32]byte
	n    uint64
}

func (c *chain) step() (packet [32]byte, n uint64) {
	var nb [8]byte
	binary.BigEndian.PutUint64(nb[:], c.n)
	mac := hmac.New(sha512.New, c.code[:])
	mac.Write([]byte("ssh-vault hole3 v1"))
	mac.Write(nb[:])
	out := mac.Sum(nil)
	copy(packet[:], out[:32])
	copy(c.code[:], out[32:])
	wipe(out)
	n = c.n
	c.n++
	return packet, n
}

// mix takes a fresh exchange into the chain code at a rotation, together
// with holes 1 and 2.
func (c *chain) mix(label string, secrets [][]byte, holes []byte) {
	mac := hmac.New(sha512.New, c.code[:])
	mac.Write([]byte("ssh-vault rekey v1 " + label))
	for _, s := range secrets {
		mac.Write(s)
	}
	mac.Write(holes)
	out := mac.Sum(nil)
	copy(c.code[:], out[:32])
	wipe(out)
}

func (c *chain) wipe() { wipe(c.code[:]); c.n = 0 }

// recordKeys mixes holes 1 and 2 into the packet key:
// HMAC-SHA512(packet key, holes, i). The left half seals the record and the
// right half makes the proof checked before anything is decrypted.
func recordKeys(packet [32]byte, holes []byte, n uint64) (seal, proof [32]byte) {
	var nb [8]byte
	binary.BigEndian.PutUint64(nb[:], n)
	mac := hmac.New(sha512.New, packet[:])
	mac.Write(holes)
	mac.Write(nb[:])
	out := mac.Sum(nil)
	copy(seal[:], out[:32])
	copy(proof[:], out[32:])
	wipe(out)
	wipe(packet[:])
	return
}

func recordAAD(n uint64, clen int) []byte {
	a := make([]byte, 0, 32)
	a = append(a, "ssh-vault rec v1"...)
	a = binary.BigEndian.AppendUint64(a, n)
	a = binary.BigEndian.AppendUint16(a, uint16(clen))
	return a
}

func recordProof(key [32]byte, aad, ct []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(aad)
	mac.Write(ct)
	return mac.Sum(nil)[:proofLen]
}

// sealRecord turns one plaintext into the bytes on the wire:
// length (2) | proof (16) | ChaCha20-Poly1305 ciphertext.
func sealRecord(c *chain, holes, plain []byte) ([]byte, error) {
	if len(plain) > MaxRecord+64 {
		return nil, errors.New("record too large")
	}
	packet, n := c.step()
	seal, proof := recordKeys(packet, holes, n)
	defer wipe(seal[:])
	defer wipe(proof[:])
	aead, err := chacha20poly1305.New(seal[:])
	if err != nil {
		return nil, err
	}
	clen := len(plain) + aead.Overhead()
	aad := recordAAD(n, clen)
	out := make([]byte, recHeader, recHeader+clen)
	binary.BigEndian.PutUint16(out, uint16(clen))
	var nonce [chacha20poly1305.NonceSize]byte // each key seals one record
	out = aead.Seal(out, nonce[:], plain, aad)
	copy(out[2:recHeader], recordProof(proof, aad, out[recHeader:]))
	return out, nil
}

// readRecord reads and opens the next record. The proof is checked before
// decrypting; any failure is ErrProof.
func readRecord(r io.Reader, c *chain, holes []byte) ([]byte, error) {
	var hdr [recHeader]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	clen := int(binary.BigEndian.Uint16(hdr[:2]))
	if clen < chacha20poly1305.Overhead || clen > MaxRecord+64+chacha20poly1305.Overhead {
		return nil, ErrProof
	}
	ct := make([]byte, clen)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	packet, n := c.step()
	seal, proof := recordKeys(packet, holes, n)
	defer wipe(seal[:])
	defer wipe(proof[:])
	aad := recordAAD(n, clen)
	if !hmac.Equal(recordProof(proof, aad, ct), hdr[2:]) {
		return nil, ErrProof
	}
	aead, err := chacha20poly1305.New(seal[:])
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	plain, err := aead.Open(ct[:0], nonce[:], ct, aad)
	if err != nil {
		return nil, ErrProof
	}
	return plain, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
