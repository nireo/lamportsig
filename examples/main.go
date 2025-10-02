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
