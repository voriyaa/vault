package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vault/internal/crypto"
	"vault/internal/storage"
)

const master = "мастер-пароль-123"

func newService(t *testing.T) (*Service, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.dat")
	return New(storage.New(path)), path
}

func created(t *testing.T) (*Service, string) {
	t.Helper()
	s, path := newService(t)
	if err := s.Create(master); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return s, path
}

func TestCreateAndUnlock(t *testing.T) {
	s, path := created(t)
	if !s.Unlocked() {
		t.Fatal("после создания хранилище должно быть открыто")
	}
	s.Lock()
	if s.Unlocked() {
		t.Fatal("после Lock хранилище должно быть закрыто")
	}

	// новый экземпляр читает тот же файл
	other := New(storage.New(path))
	if err := other.Unlock(master); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if !other.Unlocked() {
		t.Fatal("хранилище должно открыться верным паролем")
	}
}

func TestUnlockWrongPassword(t *testing.T) {
	s, path := created(t)
	s.Lock()
	_ = s

	other := New(storage.New(path))
	err := other.Unlock("неверный пароль")
	if !errors.Is(err, crypto.ErrBadKey) {
		t.Fatalf("ожидали ErrBadKey, получили %v", err)
	}
	if other.Unlocked() {
		t.Fatal("с неверным паролем хранилище открываться не должно")
	}
}

func TestShortMasterPassword(t *testing.T) {
	s, _ := newService(t)
	if err := s.Create("1234"); !errors.Is(err, ErrShortPassword) {
		t.Fatalf("ожидали ErrShortPassword, получили %v", err)
	}
}

func TestRecordsCRUD(t *testing.T) {
	s, _ := created(t)

	rec, err := s.Add(Record{Title: "Почта", Login: "voris", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID == "" {
		t.Fatal("у записи должен быть id")
	}

	list, err := s.List("")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("записей %d, ожидали 1", len(list))
	}
	if list[0].Password != "" {
		t.Fatal("в списке пароль передаваться не должен")
	}

	full, err := s.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if full.Password != "secret" {
		t.Fatalf("пароль %q, ожидали secret", full.Password)
	}

	full.Login = "voris2"
	if _, err := s.Update(full); err != nil {
		t.Fatal(err)
	}
	full, _ = s.Get(rec.ID)
	if full.Login != "voris2" {
		t.Fatal("изменение не сохранилось")
	}

	if err := s.Delete(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(rec.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ожидали ErrNotFound, получили %v", err)
	}
}

func TestRecordsSurviveRestart(t *testing.T) {
	s, path := created(t)
	if _, err := s.Add(Record{Title: "Банк", Login: "ivan", Password: "p1"}); err != nil {
		t.Fatal(err)
	}
	s.Lock()

	other := New(storage.New(path))
	if err := other.Unlock(master); err != nil {
		t.Fatal(err)
	}
	list, err := other.List("")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Title != "Банк" {
		t.Fatalf("после перезапуска записи не на месте: %+v", list)
	}
}

func TestSearch(t *testing.T) {
	s, _ := created(t)
	for _, r := range []Record{
		{Title: "Почта", Login: "voris"},
		{Title: "Банк", Login: "ivan"},
		{Title: "Гитхаб", Login: "voriyaa"},
	} {
		if _, err := s.Add(r); err != nil {
			t.Fatal(err)
		}
	}

	byTitle, err := s.List("поч")
	if err != nil {
		t.Fatal(err)
	}
	if len(byTitle) != 1 || byTitle[0].Title != "Почта" {
		t.Fatalf("поиск по названию вернул %+v", byTitle)
	}

	byLogin, err := s.List("vori")
	if err != nil {
		t.Fatal(err)
	}
	if len(byLogin) != 2 {
		t.Fatalf("поиск по логину вернул %d записей, ожидали 2", len(byLogin))
	}
}

func TestFileHasNoPlaintext(t *testing.T) {
	s, path := created(t)
	if _, err := s.Add(Record{Title: "Почта", Login: "voris", Password: "очень-секретный"}); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"очень-секретный", "voris", "Почта"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("строка %q видна в файле хранилища", secret)
		}
	}
}

func TestAutoLockByTimeout(t *testing.T) {
	s, _ := created(t)

	now := time.Now()
	s.now = func() time.Time { return now }
	if err := s.SetTimeout(5); err != nil {
		t.Fatal(err)
	}

	now = now.Add(4 * time.Minute)
	if !s.Unlocked() {
		t.Fatal("до истечения таймаута хранилище должно быть открыто")
	}

	now = now.Add(2 * time.Minute)
	if s.Unlocked() {
		t.Fatal("после таймаута хранилище должно закрыться само")
	}
	if _, err := s.List(""); !errors.Is(err, ErrLocked) {
		t.Fatalf("ожидали ErrLocked, получили %v", err)
	}
}

func TestTouchProlongsSession(t *testing.T) {
	s, _ := created(t)
	now := time.Now()
	s.now = func() time.Time { return now }

	now = now.Add(4 * time.Minute)
	if err := s.Touch(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute)
	if !s.Unlocked() {
		t.Fatal("после Touch отсчёт должен начинаться заново")
	}
}

func TestChangeMasterPassword(t *testing.T) {
	s, path := created(t)
	if _, err := s.Add(Record{Title: "Почта", Password: "p"}); err != nil {
		t.Fatal(err)
	}

	if err := s.ChangeMasterPassword("неверный", "новый-пароль-123"); !errors.Is(err, crypto.ErrBadKey) {
		t.Fatalf("смена пароля без знания старого должна падать, получили %v", err)
	}
	if err := s.ChangeMasterPassword(master, "новый-пароль-123"); err != nil {
		t.Fatal(err)
	}
	s.Lock()

	other := New(storage.New(path))
	if err := other.Unlock(master); err == nil {
		t.Fatal("старый пароль не должен подходить")
	}
	if err := other.Unlock("новый-пароль-123"); err != nil {
		t.Fatalf("новый пароль должен открывать хранилище: %v", err)
	}
	list, err := other.List("")
	if err != nil || len(list) != 1 {
		t.Fatalf("после смены пароля записи должны остаться: %+v, %v", list, err)
	}
}

func TestTamperedFileIsRejected(t *testing.T) {
	s, path := created(t)
	s.Lock()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff // правим последний байт шифртекста
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	other := New(storage.New(path))
	if err := other.Unlock(master); !errors.Is(err, crypto.ErrBadKey) {
		t.Fatalf("изменённый файл должен отвергаться, получили %v", err)
	}
}

func TestOperationsRequireUnlocked(t *testing.T) {
	s, _ := created(t)
	s.Lock()

	if _, err := s.List(""); !errors.Is(err, ErrLocked) {
		t.Fatalf("List: ожидали ErrLocked, получили %v", err)
	}
	if _, err := s.Add(Record{Title: "x"}); !errors.Is(err, ErrLocked) {
		t.Fatalf("Add: ожидали ErrLocked, получили %v", err)
	}
	if err := s.Delete("1"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Delete: ожидали ErrLocked, получили %v", err)
	}
	if _, err := s.Export(); !errors.Is(err, ErrLocked) {
		t.Fatalf("Export: ожидали ErrLocked, получили %v", err)
	}
}

func TestFilePermissions(t *testing.T) {
	s, _ := created(t)
	mode, err := s.FileMode()
	if err != nil {
		t.Fatal(err)
	}
	if mode != 0o600 {
		t.Fatalf("права на файл %o, ожидали 600", mode)
	}
}
