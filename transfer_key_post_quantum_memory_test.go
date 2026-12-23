// The expanded post-quantum private key (about 84 KiB) is held only while it
// signs; the binding and the Ed25519 seed are what a client keeps.
package connect

import (
	"crypto/ed25519"
	"testing"

	"github.com/urnetwork/connect/protocol"
)

func TestClientKeyManagerReleasesThePostQuantumPrivateKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manager := &ClientKeyManager{privateKey: privateKey, publicKey: publicKey, client: &Client{clientId: NewId()}}

	sign := func() (*protocol.PostQuantumIdentityProof, error) {
		return manager.newPostQuantumIdentityProof(protocol.SequenceRole_SequenceRoleServer, NewId(), NewId(), make([]byte, 32))
	}
	proof, err := sign()
	if err != nil {
		t.Fatal(err)
	}

	if manager.postQuantumSigner != nil {
		t.Fatal("the client key manager keeps the expanded private key after a proof")
	}

	// proofs that overlap share one derivation
	first, err := manager.acquirePostQuantumSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.acquirePostQuantumSigner(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("a key in use was expanded again")
	}
	manager.releasePostQuantumSigner(first)
	if manager.postQuantumSigner != second {
		t.Fatal("the key was dropped while a proof still held it")
	}
	manager.releasePostQuantumSigner(second)
	if manager.postQuantumSigner != nil {
		t.Fatal("the last release kept the expanded private key")
	}

	// the next proof expands the same key from the seed
	next, err := sign()
	if err != nil {
		t.Fatal(err)
	}
	_, binding, _, err := manager.postQuantumKeys()
	if err != nil {
		t.Fatal(err)
	}
	if string(proof.PublicKey) != string(binding.PublicKey) || string(next.PublicKey) != string(binding.PublicKey) {
		t.Fatal("a proof was signed with another key than the published binding")
	}
}
