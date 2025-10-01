package lamportsig

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

type PublicKey = [512][32]byte
type PrivateKey = [512][32]byte

type Keypair struct {
	privNumbers PrivateKey
	pubHashes   PublicKey
	used        bool
}

type Signature struct {
	values [256][32]byte
}

var ErrPrivateKeyUsedAgain = errors.New("keypair used again")

func makeKeypair() (*Keypair, error) {
	// the private key is a 256 pairs of 32 byte numbers here i, i+1 for even i is a pair
	pk := new(Keypair)
	for i := range 512 {
		_, err := rand.Read(pk.privNumbers[i][:])
		if err != nil {
			return nil, err
		}
	}

	// public key is a list of hashes of each of the private key's number
	for i, n := range pk.privNumbers {
		pk.pubHashes[i] = sha256.Sum256(n[:])
	}

	return pk, nil
}

func (kp *Keypair) signMessage(message string) (*Signature, error) {
	// first we need to hash the message
	msgHash := sha256.Sum256([]byte(message))
	sig := new(Signature)
	sigIdx := 0
	privIdx := 0
	for _, b := range msgHash {
		for i := range 8 {
			// TODO: destroy the values
			copy(sig.values[sigIdx][:], kp.privNumbers[privIdx+int((b>>i)&1)][:])
			sigIdx++
			privIdx += 2
		}
	}

	return sig, nil
}

func verifyMessage(signature *Signature, publicKey PublicKey, message string) bool {
	msgHash := sha256.Sum256([]byte(message))
	var hashes [256][32]byte
	pubIdx := 0
	hashIdx := 0
	for _, b := range msgHash {
		for i := range 8 {
			copy(hashes[hashIdx][:], publicKey[pubIdx+int((b>>i)&1)][:])
			hashIdx++
			pubIdx += 2
		}
	}

	for i, sigNum := range signature.values {
		sigHash := sha256.Sum256(sigNum[:])
		if !bytes.Equal(sigHash[:], hashes[i][:]) {
			return false
		}
	}

	return true
}
