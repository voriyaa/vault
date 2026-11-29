package vault

import (
	"bytes"
	"testing"
)

func TestRepeatedUnlockWipesPreviousKey(t *testing.T) {
	s, _ := created(t)
	rec, err := s.Add(Record{Title: "Проверка", Password: "test-secret"})
	if err != nil {
		t.Fatal(err)
	}
	previous := s.key
	expected := append([]byte(nil), previous...)
	if err := s.Unlock("wrong-password"); err == nil {
		t.Fatal("неверный пароль принят")
	}
	if !bytes.Equal(previous, expected) {
		t.Fatal("неудачный вход изменил действующий ключ")
	}
	if err := s.Unlock(master); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(previous, make([]byte, len(previous))) {
		t.Error("предыдущий буфер ключа не очищен")
	}
	if !bytes.Equal(s.key, expected) {
		t.Fatal("новый ключ повреждён")
	}
	got, err := s.Get(rec.ID)
	if err != nil || got.Password != rec.Password {
		t.Fatalf("запись потеряна: %v", err)
	}
	current := s.key
	s.Lock()
	if !bytes.Equal(current, make([]byte, len(current))) {
		t.Fatal("текущий ключ не очищен при блокировке")
	}
}
