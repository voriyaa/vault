package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"vault/internal/storage"
	"vault/internal/vault"
)

const (
	testPort = "8731"
	testHost = "127.0.0.1:" + testPort
	master   = "мастер-пароль-123"
)

func newTestServer(t *testing.T) (*Server, *vault.Service) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.dat")
	svc := vault.New(storage.New(path))
	return New(svc, testPort), svc
}

// do выполняет запрос к серверу. Host подставляется локальный, как это
// делает браузер при обращении к 127.0.0.1.
func do(t *testing.T, s *Server, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://"+testHost+path, reader)
	req.Host = testHost
	if body != "" || path == "/api/create" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Session", token)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func createVault(t *testing.T, s *Server) string {
	t.Helper()
	rec := do(t, s, "POST", "/api/create", "", `{"password":"`+master+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("создание хранилища: код %d, тело %s", rec.Code, rec.Body)
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Token == "" {
		t.Fatal("сервер не выдал токен сессии")
	}
	return resp.Token
}

func TestStatusBeforeCreate(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, "GET", "/api/status", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("код %d", rec.Code)
	}
	var st vault.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.HasVault || st.Unlocked {
		t.Fatalf("ожидали пустое состояние, получили %+v", st)
	}
}

func TestRecordsRequireToken(t *testing.T) {
	s, _ := newTestServer(t)
	token := createVault(t, s)

	if rec := do(t, s, "GET", "/api/records", token, ""); rec.Code != http.StatusOK {
		t.Fatalf("с токеном ожидали 200, получили %d", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/records", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("без токена ожидали 401, получили %d", rec.Code)
	}
	wrong := strings.Repeat("a", len(token))
	if rec := do(t, s, "GET", "/api/records", wrong, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("с чужим токеном ожидали 401, получили %d", rec.Code)
	}
}

func TestLockInvalidatesToken(t *testing.T) {
	s, _ := newTestServer(t)
	token := createVault(t, s)

	if rec := do(t, s, "POST", "/api/lock", token, ""); rec.Code != http.StatusOK {
		t.Fatalf("блокировка: код %d", rec.Code)
	}
	if rec := do(t, s, "GET", "/api/records", token, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("после блокировки ожидали 401, получили %d", rec.Code)
	}
}

// Сервер отвечает только на запросы с локальным Host. Иначе чужой сайт мог
// бы навести домен на 127.0.0.1 и достучаться до хранилища из браузера.
func TestForeignHostRejected(t *testing.T) {
	s, _ := newTestServer(t)
	req := httptest.NewRequest("GET", "http://evil.example/api/status", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ожидали 403, получили %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, "GET", "/api/status", "", "")
	headers := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	}
	for name, want := range headers {
		if got := rec.Header().Get(name); got != want {
			t.Fatalf("заголовок %s равен %q, ожидали %q", name, got, want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("политика безопасности не задана: %q", csp)
	}
}

func TestRecordRoundTripOverHTTP(t *testing.T) {
	s, _ := newTestServer(t)
	token := createVault(t, s)

	rec := do(t, s, "POST", "/api/records", token, `{"title":"Почта","login":"voris","password":"secret"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("создание записи: код %d, тело %s", rec.Code, rec.Body)
	}
	var created vault.Record
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	list := do(t, s, "GET", "/api/records?q=поч", token, "")
	var records []vault.Record
	if err := json.Unmarshal(list.Body.Bytes(), &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("поиск вернул %d записей", len(records))
	}
	if records[0].Password != "" {
		t.Fatal("в списке не должно быть паролей")
	}

	one := do(t, s, "GET", "/api/records/"+created.ID, token, "")
	var full vault.Record
	if err := json.Unmarshal(one.Body.Bytes(), &full); err != nil {
		t.Fatal(err)
	}
	if full.Password != "secret" {
		t.Fatalf("пароль %q, ожидали secret", full.Password)
	}

	del := do(t, s, "DELETE", "/api/records/"+created.ID, token, "")
	if del.Code != http.StatusOK {
		t.Fatalf("удаление: код %d", del.Code)
	}
	if rec := do(t, s, "GET", "/api/records/"+created.ID, token, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("ожидали 404, получили %d", rec.Code)
	}
}

func TestGenerateEndpoint(t *testing.T) {
	s, _ := newTestServer(t)
	token := createVault(t, s)

	rec := do(t, s, "POST", "/api/generate", token, `{"length":24,"upper":true,"digits":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("код %d, тело %s", rec.Code, rec.Body)
	}
	var resp struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Password) != 24 {
		t.Fatalf("длина пароля %d, ожидали 24", len(resp.Password))
	}

	bad := do(t, s, "POST", "/api/generate", token, `{"length":4}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("на недопустимую длину ожидали 400, получили %d", bad.Code)
	}
}

func TestIndexPageIsServed(t *testing.T) {
	s, _ := newTestServer(t)
	rec := do(t, s, "GET", "/", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("код %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<title>Vault</title>") {
		t.Fatal("интерфейс не отдаётся")
	}
}
