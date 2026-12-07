package vault

import (
	"bytes"
	"errors"
	"testing"
	"time"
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

func TestUnlockDelayAllowsReadingRecords(t *testing.T) {
	s, _ := created(t)
	if _, err := s.Add(Record{Title: "Тестовая запись"}); err != nil {
		t.Fatal(err)
	}
	s.failed = 4
	waiting := make(chan time.Duration, 1)
	resume := make(chan struct{})
	finished := make(chan struct{})
	defer func() {
		close(resume)
		<-finished
	}()
	s.wait = func(delay time.Duration) {
		waiting <- delay
		<-resume
	}
	go func() {
		defer close(finished)
		_ = s.Unlock("неверный пароль")
	}()
	select {
	case delay := <-waiting:
		if delay != time.Second {
			t.Fatalf("задержка %s, ожидали 1 с", delay)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("попытка входа не дошла до ожидания")
	}
	result := make(chan error, 1)
	go func() {
		records, err := s.List("")
		if err == nil && (len(records) != 1 || records[0].Title != "Тестовая запись") {
			err = errors.New("ожидали сохранённую запись")
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("чтение ждёт завершения задержки входа")
	}
	if err := s.Unlock(master); !errors.Is(err, ErrUnlockInProgress) {
		t.Fatalf("параллельная попытка входа: %v", err)
	}
	t.Log("чтение закончено, пока первая попытка входа ещё ждёт")
}

func TestUnlockDelayIsCapped(t *testing.T) {
	for failed, want := range map[int]time.Duration{2: 0, 3: 500 * time.Millisecond, 4: time.Second, 6: 4 * time.Second, 7: 5 * time.Second, 38: 5 * time.Second} {
		if got := unlockDelay(failed); got != want {
			t.Errorf("после %d ошибок: %s, ожидали %s", failed, got, want)
		}
	}
}
