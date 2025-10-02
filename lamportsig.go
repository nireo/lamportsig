package lamportsig

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
)

// PublicKey is a 512-element array containing 256 pairs of SHA-256 hashes for each
// random number in the private key
type PublicKey = [512][32]byte

// PrivateKey is a 512-element array containing 256 pairs of random 32-byte numbers
type PrivateKey = [512][32]byte

// Keypair holds the private and public keys along with a flag indicating if it has been used
type Keypair struct {
	privNumbers PrivateKey
	pubHashes   PublicKey
	used        bool
}

// Signature holds the 256 values that make up a Lamport signature
type Signature struct {
	values [256][32]byte
}

var (
	ErrPrivateKeyUsedAgain = errors.New("keypair used again")
	ErrInvalidSignature    = errors.New("invalid signature")
)

// GenerateKeypair creates a new Lamport Signature keypair
func GenerateKeypair() (*Keypair, error) {
	return generateKeypairWithRand(rand.Reader)
}

func generateKeypairWithRand(rng io.Reader) (*Keypair, error) {
	kp := new(Keypair)

	for i := range 512 {
		if _, err := io.ReadFull(rng, kp.privNumbers[i][:]); err != nil {
			return nil, err
		}
	}

	for i := range 512 {
		kp.pubHashes[i] = sha256.Sum256(kp.privNumbers[i][:])
	}
	return kp, nil
}

// Sign creates a signature for the given message
// the keypair cannot be used again after signing
func (kp *Keypair) Sign(message []byte) (*Signature, error) {
	if kp.used {
		return nil, ErrPrivateKeyUsedAgain
	}
	kp.used = true
	defer kp.erasePrivateKey()

	msgHash := sha256.Sum256(message)
	sig := new(Signature)

	sigIdx := 0
	privIdx := 0

	for _, b := range msgHash {
		for bitPos := range 8 {
			bit := (b >> bitPos) & 1 // pair index
			copy(sig.values[sigIdx][:], kp.privNumbers[privIdx+int(bit)][:])
			sigIdx++
			privIdx += 2
		}
	}

	return sig, nil
}

// SignString is a convenience method for signing strings
func (kp *Keypair) SignString(message string) (*Signature, error) {
	return kp.Sign([]byte(message))
}

// Verify checks if a signature is valid for the given message and public key
func Verify(signature *Signature, publicKey PublicKey, message []byte) bool {
	msgHash := sha256.Sum256(message)

	sigIdx := 0
	pubIdx := 0

	// for each bit in the hash we need to verify that the signature value matches the expected public key value
	for _, b := range msgHash {
		for bitPos := range 8 {
			bit := (b >> bitPos) & 1 // 0 or 1 this is the pair index
			expectedHash := publicKey[pubIdx+int(bit)]

			sigHash := sha256.Sum256(signature.values[sigIdx][:])
			if subtle.ConstantTimeCompare(sigHash[:], expectedHash[:]) != 1 {
				return false
			}

			sigIdx++
			pubIdx += 2
		}
	}

	return true
}

// VerifyString is a convenience method for verifying string messages
func VerifyString(signature *Signature, publicKey PublicKey, message string) bool {
	return Verify(signature, publicKey, []byte(message))
}

// erasePrivateKey zeroes out the private key as it should only be used once
func (kp *Keypair) erasePrivateKey() {
	for i := range kp.privNumbers {
		for j := range kp.privNumbers[i] {
			kp.privNumbers[i][j] = 0
		}
	}
}

// PublicKey returns a copy of the public key
func (kp *Keypair) PublicKey() PublicKey {
	return kp.pubHashes
}

// IsUsed returns whether this keypair has already been used to sign
func (kp *Keypair) IsUsed() bool {
	return kp.used
}
