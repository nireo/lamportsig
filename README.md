# lamport signature implementation in go

Lamport signatures are a way to constructing a digital signature. This implementation uses the SHA256 hash function as the cryptographic hash function.

## how it works

Alice first generates a private key with 256 pairs of 32 byte numbers. The public key is formed by hashing each of the pairs of numbers using the given hash function. 

To sign a message Alice hashes the given message using the hash function and then goes through the bits in the result. If the bit is 0 we take the first private number or if it is 1 we take the second. These 256 numbers now form the signature of the message. This is also the reason why we can't reuse the keys as the private key is unraveled more after each check.

To verify a message Bob hashes the content of the message and also loops over the bits. If he encounters a 0 he takes the first element of the public key hashes and if he encounters a 1 he takes the second element. Then he hashes that given number using the hash function and compares the public key value to the hashed number from the signature. If all of them match, then the signature is valid.

## example

```go
package main

import (
	"log"

	"github.com/nireo/lamportsig"
)

func main() {
	kp, err := lamportsig.GenerateKeypair()
	if err != nil {
		log.Fatalln("failed to generate keypair:", err)
	}

	msg := []byte("hi bob! :-)")
	sig, err := kp.Sign(msg)
	if err != nil {
		log.Fatalln("failed to sign message:", err)
	}

	if !lamportsig.Verify(sig, kp.PublicKey(), msg) {
		log.Fatalln("failed to verify signature")
	} else {
		log.Println("signature verified")
	}
}
```
