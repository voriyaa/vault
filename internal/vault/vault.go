// Package vault — логика работы с хранилищем: открытие, блокировка и
// операции над записями. Ключ живёт здесь и только пока хранилище открыто.
package vault

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"vault/internal/crypto"
	"vault/internal/storage"
)

var (
	ErrLocked           = errors.New("хранилище заблокировано")
	ErrNotFound         = errors.New("запись не найдена")
	ErrExists           = errors.New("хранилище уже создано")
	ErrNoVault          = errors.New("хранилище ещё не создано")
	ErrUnlockInProgress = errors.New("попытка открытия уже выполняется")
	ErrShortPassword    = errors.New("мастер-пароль должен быть не короче 8 символов")
)

const (
	minMasterPassword = 8
	defaultTimeoutMin = 5
	maxTimeoutMin     = 120
)

// Record — одна запись хранилища.
type Record struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Login     string    `json:"login"`
	Password  string    `json:"password"`
	URL       string    `json:"url"`
	Note      string    `json:"note"`
	UpdatedAt time.Time `json:"updated_at"`
}

// data — то, что лежит внутри шифртекста.
type data struct {
	Records    []Record `json:"records"`
	TimeoutMin int      `json:"timeout_min"`
}

// Service хранит состояние открытого хранилища.
type Service struct {
	mu       sync.Mutex
	unlockMu sync.Mutex // не допускает параллельных попыток входа
	store    *storage.Store

	key    []byte
	salt   []byte
	params crypto.Params
	data   *data

	lastSeen time.Time
	failed   int

	now  func() time.Time    // подменяется в тестах
	wait func(time.Duration) // подменяется в тестах
}

func New(store *storage.Store) *Service {
	return &Service{store: store, now: time.Now, wait: time.Sleep}
}

func (s *Service) Exists() bool { return s.store.Exists() }

// Create создаёт новое хранилище и сразу открывает его.
func (s *Service) Create(password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.store.Exists() {
		return ErrExists
	}
	if len([]rune(password)) < minMasterPassword {
		return ErrShortPassword
	}

	salt, err := crypto.Random(crypto.SaltSize)
	if err != nil {
		return err
	}
	params := crypto.DefaultParams()
	key, err := crypto.DeriveKey(password, salt, params)
	if err != nil {
		return err
	}

	s.key, s.salt, s.params = key, salt, params
	s.data = &data{Records: []Record{}, TimeoutMin: defaultTimeoutMin}
	s.lastSeen = s.now()

	if err := s.save(); err != nil {
		s.wipe()
		return err
	}
	return nil
}

// Unlock открывает хранилище. При повторных неудачах ответ намеренно
// замедляется: вместе со стоимостью Argon2id это делает перебор дорогим.
func (s *Service) Unlock(password string) error {
	if !s.unlockMu.TryLock() {
		return ErrUnlockInProgress
	}
	defer s.unlockMu.Unlock()

	s.mu.Lock()
	delay := unlockDelay(s.failed)
	s.mu.Unlock()
	// Ожидание ограничивает новые попытки входа и не мешает чтению записей.
	if delay > 0 {
		s.wait(delay)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.store.Exists() {
		return ErrNoVault
	}

	blob, err := s.store.Load()
	if err != nil {
		return err
	}
	key, err := crypto.DeriveKey(password, blob.Salt, blob.Params)
	if err != nil {
		return err
	}
	plaintext, err := crypto.Decrypt(key, blob.Nonce, blob.Ciphertext, blob.Header())
	if err != nil {
		crypto.Wipe(key)
		s.failed++
		return err
	}

	var d data
	if err := json.Unmarshal(plaintext, &d); err != nil {
		crypto.Wipe(key)
		crypto.Wipe(plaintext)
		return fmt.Errorf("хранилище расшифровано, но содержимое повреждено: %w", err)
	}
	crypto.Wipe(plaintext)

	if d.TimeoutMin <= 0 {
		d.TimeoutMin = defaultTimeoutMin
	}
	// Повторный вход заменяет ключ: прежний буфер нужно затереть до потери ссылки.
	crypto.Wipe(s.key)
	s.key, s.salt, s.params = key, blob.Salt, blob.Params
	s.data = &d
	s.lastSeen = s.now()
	s.failed = 0
	return nil
}

func unlockDelay(failed int) time.Duration {
	switch {
	case failed < 3:
		return 0
	case failed >= 7:
		return 5 * time.Second
	default:
		return (500 * time.Millisecond) << uint(failed-3)
	}
}

// Lock закрывает хранилище и затирает ключ в памяти.
func (s *Service) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wipe()
}

func (s *Service) wipe() {
	crypto.Wipe(s.key)
	s.key = nil
	s.data = nil
}

// Unlocked сообщает, открыто ли хранилище, и попутно закрывает его, если
// вышло время бездействия.
func (s *Service) Unlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockIfExpired()
	return s.key != nil
}

// LockIfExpired вызывается по таймеру, чтобы ключ исчезал из памяти даже
// если браузер закрыли и запросов больше нет.
func (s *Service) LockIfExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockIfExpired()
}

func (s *Service) lockIfExpired() {
	if s.key == nil {
		return
	}
	if s.now().Sub(s.lastSeen) >= s.timeout() {
		s.wipe()
	}
}

func (s *Service) timeout() time.Duration {
	if s.data == nil || s.data.TimeoutMin <= 0 {
		return defaultTimeoutMin * time.Minute
	}
	return time.Duration(s.data.TimeoutMin) * time.Minute
}

// Touch продлевает сессию. Вызывается на каждый разрешённый запрос.
func (s *Service) Touch() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockIfExpired()
	if s.key == nil {
		return ErrLocked
	}
	s.lastSeen = s.now()
	return nil
}

// Status — состояние для интерфейса.
type Status struct {
	HasVault   bool `json:"has_vault"`
	Unlocked   bool `json:"unlocked"`
	TimeoutMin int  `json:"timeout_min"`
}

func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockIfExpired()
	st := Status{HasVault: s.store.Exists(), Unlocked: s.key != nil, TimeoutMin: defaultTimeoutMin}
	if s.data != nil {
		st.TimeoutMin = s.data.TimeoutMin
	}
	return st
}

// List возвращает записи, подходящие под запрос, без паролей: пароль
// отдаётся только по запросу конкретной записи.
func (s *Service) List(query string) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return nil, err
	}

	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]Record, 0, len(s.data.Records))
	for _, r := range s.data.Records {
		if q != "" && !strings.Contains(strings.ToLower(r.Title), q) &&
			!strings.Contains(strings.ToLower(r.Login), q) {
			continue
		}
		r.Password = ""
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out, nil
}

func (s *Service) Get(id string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return Record{}, err
	}
	i := s.indexOf(id)
	if i < 0 {
		return Record{}, ErrNotFound
	}
	return s.data.Records[i], nil
}

func (s *Service) Add(r Record) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return Record{}, err
	}
	if strings.TrimSpace(r.Title) == "" {
		return Record{}, errors.New("название не может быть пустым")
	}
	id, err := newID()
	if err != nil {
		return Record{}, err
	}
	r.ID = id
	r.UpdatedAt = s.now().UTC()
	s.data.Records = append(s.data.Records, r)
	if err := s.save(); err != nil {
		s.data.Records = s.data.Records[:len(s.data.Records)-1]
		return Record{}, err
	}
	return r, nil
}

func (s *Service) Update(r Record) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return Record{}, err
	}
	i := s.indexOf(r.ID)
	if i < 0 {
		return Record{}, ErrNotFound
	}
	if strings.TrimSpace(r.Title) == "" {
		return Record{}, errors.New("название не может быть пустым")
	}
	old := s.data.Records[i]
	r.UpdatedAt = s.now().UTC()
	s.data.Records[i] = r
	if err := s.save(); err != nil {
		s.data.Records[i] = old
		return Record{}, err
	}
	return r, nil
}

func (s *Service) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	i := s.indexOf(id)
	if i < 0 {
		return ErrNotFound
	}
	saved := s.data.Records
	s.data.Records = append(append([]Record{}, saved[:i]...), saved[i+1:]...)
	if err := s.save(); err != nil {
		s.data.Records = saved
		return err
	}
	return nil
}

// ChangeMasterPassword перешифровывает хранилище на новый пароль: новая
// соль, новый ключ, старый ключ затирается.
func (s *Service) ChangeMasterPassword(oldPassword, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if len([]rune(newPassword)) < minMasterPassword {
		return ErrShortPassword
	}

	oldKey, err := crypto.DeriveKey(oldPassword, s.salt, s.params)
	if err != nil {
		return err
	}
	defer crypto.Wipe(oldKey)
	if subtle.ConstantTimeCompare(oldKey, s.key) != 1 {
		s.failed++
		return crypto.ErrBadKey
	}

	salt, err := crypto.Random(crypto.SaltSize)
	if err != nil {
		return err
	}
	params := crypto.DefaultParams()
	key, err := crypto.DeriveKey(newPassword, salt, params)
	if err != nil {
		return err
	}

	prevKey, prevSalt, prevParams := s.key, s.salt, s.params
	s.key, s.salt, s.params = key, salt, params
	if err := s.save(); err != nil {
		s.key, s.salt, s.params = prevKey, prevSalt, prevParams
		crypto.Wipe(key)
		return err
	}
	crypto.Wipe(prevKey)
	return nil
}

// SetTimeout меняет время бездействия до автоблокировки.
func (s *Service) SetTimeout(minutes int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return err
	}
	if minutes < 1 || minutes > maxTimeoutMin {
		return fmt.Errorf("таймаут должен быть от 1 до %d минут", maxTimeoutMin)
	}
	old := s.data.TimeoutMin
	s.data.TimeoutMin = minutes
	if err := s.save(); err != nil {
		s.data.TimeoutMin = old
		return err
	}
	return nil
}

// Export отдаёт файл хранилища как есть, то есть в зашифрованном виде.
func (s *Service) Export() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		return nil, err
	}
	return s.store.Raw()
}

// Path — путь к файлу хранилища, показывается в настройках.
func (s *Service) Path() string { return s.store.Path() }

func (s *Service) check() error {
	s.lockIfExpired()
	if s.key == nil {
		return ErrLocked
	}
	s.lastSeen = s.now()
	return nil
}

func (s *Service) indexOf(id string) int {
	for i, r := range s.data.Records {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// save шифрует текущее состояние и записывает его на диск. Вызывается
// только из методов, которые уже держат мьютекс.
func (s *Service) save() error {
	plaintext, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	defer crypto.Wipe(plaintext)

	blob := storage.Blob{Params: s.params, Salt: s.salt}
	// Nonce попадает в заголовок, а заголовок подписывается, поэтому
	// шифруем в два шага: сначала получаем nonce, потом собираем AAD.
	nonce, err := crypto.Random(crypto.NonceSize)
	if err != nil {
		return err
	}
	blob.Nonce = nonce
	ciphertext, err := crypto.Seal(s.key, nonce, plaintext, blob.Header())
	if err != nil {
		return err
	}
	blob.Ciphertext = ciphertext
	return s.store.Save(blob)
}

func newID() (string, error) {
	b, err := crypto.Random(8)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// FileMode возвращает права доступа к файлу хранилища. Нужна для теста и
// для вывода предупреждения, если права слишком широкие.
func (s *Service) FileMode() (os.FileMode, error) {
	info, err := os.Stat(s.store.Path())
	if err != nil {
		return 0, err
	}
	return info.Mode().Perm(), nil
}
