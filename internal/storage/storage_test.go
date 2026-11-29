package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"vault/internal/crypto"
)

func sampleBlob() Blob {
	return Blob{
		Params:     crypto.DefaultParams(),
		Salt:       bytes.Repeat([]byte{1}, crypto.SaltSize),
		Nonce:      bytes.Repeat([]byte{2}, crypto.NonceSize),
		Ciphertext: []byte("шифртекст"),
	}
}

func TestMarshalUnmarshal(t *testing.T) {
	in := sampleBlob()
	out, err := Unmarshal(in.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if out.Params != in.Params {
		t.Fatalf("параметры не совпали: %+v и %+v", out.Params, in.Params)
	}
	if !bytes.Equal(out.Salt, in.Salt) || !bytes.Equal(out.Nonce, in.Nonce) {
		t.Fatal("соль или nonce не совпали")
	}
	if !bytes.Equal(out.Ciphertext, in.Ciphertext) {
		t.Fatal("шифртекст не совпал")
	}
}

func TestUnmarshalRejectsGarbage(t *testing.T) {
	if _, err := Unmarshal([]byte("не хранилище")); err == nil {
		t.Fatal("ожидали ошибку формата")
	}
	if _, err := Unmarshal(nil); err == nil {
		t.Fatal("ожидали ошибку на пустых данных")
	}
}

func TestUnmarshalRejectsWeakParams(t *testing.T) {
	b := sampleBlob()
	b.Params.Memory = 1024 // 1 МиБ: подбор пароля стал бы дешёвым
	if _, err := Unmarshal(b.Marshal()); err == nil {
		t.Fatal("ожидали отказ при заниженных параметрах Argon2id")
	}
}

func TestHeaderIsCoveredBySignature(t *testing.T) {
	// Заголовок целиком уходит в AAD, поэтому правка любого его байта
	// меняет AAD и ломает проверку тега при расшифровке.
	b := sampleBlob()
	header := b.Header()
	b.Salt[0] ^= 0xff
	if bytes.Equal(header, b.Header()) {
		t.Fatal("изменение соли должно менять заголовок")
	}
}

func TestSaveIsAtomicAndMakesBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "vault.dat")
	store := New(path)

	first := sampleBlob()
	if err := store.Save(first); err != nil {
		t.Fatal(err)
	}
	if !store.Exists() {
		t.Fatal("файл не создан")
	}
	if _, err := os.Stat(store.BackupPath()); err == nil {
		t.Fatal("при первой записи копии быть не должно")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("права на файл %o, ожидали 600", mode)
	}

	second := sampleBlob()
	second.Ciphertext = []byte("новый шифртекст")
	if err := store.Save(second); err != nil {
		t.Fatal(err)
	}

	backup, err := os.ReadFile(store.BackupPath())
	if err != nil {
		t.Fatalf("копия не создана: %v", err)
	}
	if !bytes.Equal(backup, first.Marshal()) {
		t.Fatal("в копии лежит не предыдущая версия файла")
	}

	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("остался временный файл %s", e.Name())
		}
	}
}
