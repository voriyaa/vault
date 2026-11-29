package server

import (
	"crypto/subtle"
	"encoding/hex"
	"sync"

	"vault/internal/crypto"
)

// sessions хранит токен текущей сессии. Пользователь один, поэтому токен
// тоже один: при новом открытии хранилища старый перестаёт работать.
//
// Токен передаётся в заголовке X-Vault-Session, а не в куке. Так браузер не
// подставляет его автоматически, и сторонний сайт не может выполнить запрос
// к нашему серверу от имени пользователя.
type sessions struct {
	mu    sync.Mutex
	token string
}

func newSessions() *sessions { return &sessions{} }

func (s *sessions) start() (string, error) {
	b, err := crypto.Random(32)
	if err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = token
	return token, nil
}

// valid сравнивает токены за постоянное время, чтобы по времени ответа
// нельзя было подбирать токен по символам.
func (s *sessions) valid(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == "" || len(token) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) == 1
}

func (s *sessions) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = ""
}
