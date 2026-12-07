// Package crypto содержит всю криптографию хранилища: вывод ключа из
// мастер-пароля и шифрование данных. Больше нигде в проекте ключей нет.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize   = 32 // AES-256
	SaltSize  = 16
	NonceSize = 12 // стандартный размер nonce для GCM

	maxArgonTime    = 10
	maxArgonMemory  = 256 * 1024 // КиБ: не более 256 МиБ на вывод ключа
	maxArgonThreads = 16
)

// ErrBadKey возвращается, когда данные не расшифровываются: либо пароль
// неверный, либо файл изменили. Различить эти случаи нельзя и не нужно.
var ErrBadKey = errors.New("неверный мастер-пароль или файл повреждён")

// Params — параметры Argon2id. Хранятся в заголовке файла, чтобы старое
// хранилище открывалось после изменения значений по умолчанию.
type Params struct {
	Time    uint32 // число проходов
	Memory  uint32 // память в КиБ
	Threads uint8
}

// DefaultParams: 64 МиБ памяти и 3 прохода. На обычном ноутбуке это примерно
// 0.1-0.3 секунды на попытку, то есть перебор паролей становится дорогим.
func DefaultParams() Params {
	return Params{Time: 3, Memory: 64 * 1024, Threads: 4}
}

// Valid ограничивает стоимость вывода ключа из недоверенного заголовка.
// Подлинность заголовка проверяется GCM только после вычисления ключа.
func (p Params) Valid() bool {
	return p.Time >= 1 && p.Time <= maxArgonTime &&
		p.Memory >= 16*1024 && p.Memory <= maxArgonMemory &&
		p.Threads >= 1 && p.Threads <= maxArgonThreads
}

// DeriveKey выводит ключ шифрования из мастер-пароля и соли.
func DeriveKey(password string, salt []byte, p Params) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("длина соли %d, ожидалось %d", len(salt), SaltSize)
	}
	if !p.Valid() {
		return nil, errors.New("недопустимые параметры Argon2id")
	}
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, KeySize), nil
}

// Seal шифрует данные и одновременно подписывает их вместе с aad
// (заголовком файла). Nonce передаётся снаружи, потому что он входит в
// заголовок, а заголовок нужно знать до шифрования.
func Seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("длина nonce %d, ожидалось %d", len(nonce), NonceSize)
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// Decrypt расшифровывает данные и проверяет, что ни шифртекст, ни заголовок
// не менялись. При любом несовпадении возвращает ErrBadKey.
func Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, ErrBadKey
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrBadKey
	}
	return plaintext, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("длина ключа %d, ожидалось %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Random возвращает n случайных байт из системного источника.
func Random(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("нет доступа к источнику случайности: %w", err)
	}
	return b, nil
}

// Wipe затирает буфер нулями. Нужен, чтобы ключ не оставался в памяти
// после блокировки хранилища.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
