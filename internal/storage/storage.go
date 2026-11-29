// Package storage отвечает за файл хранилища: формат, чтение, атомарную
// запись и резервную копию. Что лежит внутри шифртекста, он не знает.
package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"vault/internal/crypto"
)

// Формат файла vault.dat:
//
//	 0..5   magic "VAULT1"
//	 6      версия формата
//	 7..10  Argon2id time       (big endian uint32)
//	11..14  Argon2id memory, КиБ
//	15      Argon2id threads
//	16..31  соль
//	32..43  nonce
//	44..    шифртекст + тег аутентичности GCM
//
// Весь заголовок (байты 0..43) передаётся в AES-GCM как AAD, поэтому
// подмена версии, параметров Argon2id или соли обнаруживается при открытии.
const (
	headerSize = 44
	version    = 1
)

var magic = [6]byte{'V', 'A', 'U', 'L', 'T', '1'}

// ErrBadFormat означает, что файл вообще не похож на хранилище.
var ErrBadFormat = errors.New("файл не является хранилищем Vault")

// Blob — содержимое файла в разобранном виде.
type Blob struct {
	Params     crypto.Params
	Salt       []byte
	Nonce      []byte
	Ciphertext []byte
}

// Header возвращает заголовок файла. Он же используется как AAD.
func (b Blob) Header() []byte {
	h := make([]byte, headerSize)
	copy(h[0:6], magic[:])
	h[6] = version
	binary.BigEndian.PutUint32(h[7:11], b.Params.Time)
	binary.BigEndian.PutUint32(h[11:15], b.Params.Memory)
	h[15] = b.Params.Threads
	copy(h[16:32], b.Salt)
	copy(h[32:44], b.Nonce)
	return h
}

// Marshal собирает файл целиком.
func (b Blob) Marshal() []byte {
	return append(b.Header(), b.Ciphertext...)
}

// Unmarshal разбирает файл. Ошибки формата здесь, ошибки пароля позже.
func Unmarshal(raw []byte) (Blob, error) {
	if len(raw) < headerSize {
		return Blob{}, ErrBadFormat
	}
	if string(raw[0:6]) != string(magic[:]) {
		return Blob{}, ErrBadFormat
	}
	if raw[6] != version {
		return Blob{}, fmt.Errorf("версия формата %d не поддерживается", raw[6])
	}
	b := Blob{
		Params: crypto.Params{
			Time:    binary.BigEndian.Uint32(raw[7:11]),
			Memory:  binary.BigEndian.Uint32(raw[11:15]),
			Threads: raw[15],
		},
		Salt:       append([]byte(nil), raw[16:32]...),
		Nonce:      append([]byte(nil), raw[32:44]...),
		Ciphertext: append([]byte(nil), raw[headerSize:]...),
	}
	if !b.Params.Valid() {
		return Blob{}, errors.New("в заголовке файла недопустимые параметры Argon2id")
	}
	return b, nil
}

// Store — файл хранилища на диске.
type Store struct {
	path string
}

func New(path string) *Store { return &Store{path: path} }

func (s *Store) Path() string { return s.path }

// BackupPath — путь к копии предыдущей версии файла.
func (s *Store) BackupPath() string { return s.path + ".bak" }

func (s *Store) Exists() bool {
	info, err := os.Stat(s.path)
	return err == nil && !info.IsDir()
}

// Raw возвращает файл как есть. Используется для выгрузки резервной копии:
// наружу уходит ровно то, что лежит на диске, то есть шифртекст.
func (s *Store) Raw() ([]byte, error) { return os.ReadFile(s.path) }

func (s *Store) Load() (Blob, error) {
	raw, err := s.Raw()
	if err != nil {
		return Blob{}, err
	}
	return Unmarshal(raw)
}

// Save записывает хранилище. Сначала копия предыдущей версии, потом запись
// во временный файл и переименование: при сбое на месте останется либо
// старый файл целиком, либо новый целиком, но не обрезанный.
func (s *Store) Save(b Blob) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if s.Exists() {
		if err := copyFile(s.path, s.BackupPath()); err != nil {
			return fmt.Errorf("не удалось сделать резервную копию: %w", err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // сработает, только если переименование не удалось

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b.Marshal()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}

// DefaultPath — путь к хранилищу по умолчанию: ~/.vault/vault.dat
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".vault", "vault.dat"), nil
}
