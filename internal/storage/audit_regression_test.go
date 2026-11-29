package storage

import (
	"testing"
	"vault/internal/crypto"
)

func TestUnmarshalRejectsExcessiveArgon2Parameters(t *testing.T) {
	for _, params := range []crypto.Params{
		{Time: 11, Memory: 64 * 1024, Threads: 4},
		{Time: 3, Memory: 256*1024 + 1, Threads: 4},
		{Time: 3, Memory: 64 * 1024, Threads: 17},
		{Time: ^uint32(0), Memory: ^uint32(0), Threads: 255},
	} {
		blob := Blob{Params: params, Salt: make([]byte, crypto.SaltSize), Nonce: make([]byte, crypto.NonceSize), Ciphertext: make([]byte, 16)}
		if _, err := Unmarshal(blob.Marshal()); err == nil {
			t.Errorf("параметры %+v приняты из файла", params)
		}
	}
}
