package crypto

import (
	"bytes"
	"errors"
	"testing"
)

// быстрые параметры: для тестов стойкость не нужна, нужна скорость
var testParams = Params{Time: 1, Memory: 16 * 1024, Threads: 1}

func deriveOrFail(t *testing.T, password string, salt []byte) []byte {
	t.Helper()
	key, err := DeriveKey(password, salt, testParams)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	return key
}

func TestDeriveKeyDeterministic(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, SaltSize)
	a := deriveOrFail(t, "пароль", salt)
	b := deriveOrFail(t, "пароль", salt)
	if !bytes.Equal(a, b) {
		t.Fatal("один пароль и одна соль должны давать один ключ")
	}
	if len(a) != KeySize {
		t.Fatalf("длина ключа %d, ожидалось %d", len(a), KeySize)
	}
}

func TestDeriveKeyDependsOnSalt(t *testing.T) {
	a := deriveOrFail(t, "пароль", bytes.Repeat([]byte{1}, SaltSize))
	b := deriveOrFail(t, "пароль", bytes.Repeat([]byte{2}, SaltSize))
	if bytes.Equal(a, b) {
		t.Fatal("разная соль должна давать разные ключи")
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	key := deriveOrFail(t, "пароль", bytes.Repeat([]byte{3}, SaltSize))
	nonce, err := Random(NonceSize)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("заголовок")
	plaintext := []byte("секретные данные")

	ciphertext, err := Seal(key, nonce, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("открытый текст виден в шифртексте")
	}

	got, err := Decrypt(key, nonce, ciphertext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("получили %q, ожидали %q", got, plaintext)
	}
}

func TestDecryptRejectsChanges(t *testing.T) {
	key := deriveOrFail(t, "пароль", bytes.Repeat([]byte{4}, SaltSize))
	other := deriveOrFail(t, "другой пароль", bytes.Repeat([]byte{4}, SaltSize))
	nonce, _ := Random(NonceSize)
	aad := []byte("заголовок")
	ciphertext, err := Seal(key, nonce, []byte("секрет"), aad)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]func() ([]byte, error){
		"чужой ключ": func() ([]byte, error) {
			return Decrypt(other, nonce, ciphertext, aad)
		},
		"изменён шифртекст": func() ([]byte, error) {
			broken := append([]byte(nil), ciphertext...)
			broken[0] ^= 0xff
			return Decrypt(key, nonce, broken, aad)
		},
		"изменён заголовок": func() ([]byte, error) {
			return Decrypt(key, nonce, ciphertext, []byte("другой заголовок"))
		},
		"изменён nonce": func() ([]byte, error) {
			broken := append([]byte(nil), nonce...)
			broken[0] ^= 0xff
			return Decrypt(key, broken, ciphertext, aad)
		},
	}

	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := run(); !errors.Is(err, ErrBadKey) {
				t.Fatalf("ожидали ErrBadKey, получили %v", err)
			}
		})
	}
}

func TestParamsValid(t *testing.T) {
	if (Params{Time: 1, Memory: 1024, Threads: 1}).Valid() {
		t.Fatal("параметры с 1 МиБ памяти не должны проходить проверку")
	}
	if !DefaultParams().Valid() {
		t.Fatal("параметры по умолчанию должны быть допустимыми")
	}
}

func TestWipe(t *testing.T) {
	b := []byte{1, 2, 3}
	Wipe(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("байт %d не затёрт", i)
		}
	}
}
