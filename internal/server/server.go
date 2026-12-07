// Package server поднимает локальный HTTP-сервер: отдаёт веб-интерфейс и
// обслуживает запросы от него.
package server

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"vault/internal/pwgen"
	"vault/internal/vault"
)

//go:embed web
var webFiles embed.FS

// Server связывает HTTP и сервис хранилища.
type Server struct {
	svc      *vault.Service
	sessions *sessions
	handler  http.Handler
	// port нужен, чтобы проверять заголовок Host.
	port string
}

func New(svc *vault.Service, port string) *Server {
	s := &Server{svc: svc, sessions: newSessions(), port: port}

	mux := http.NewServeMux()
	static, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err) // возможно только при сломанной сборке
	}
	mux.Handle("GET /", http.FileServer(http.FS(static)))

	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("POST /api/create", s.create)
	mux.HandleFunc("POST /api/unlock", s.unlock)
	mux.HandleFunc("POST /api/lock", s.auth(s.lock))
	mux.HandleFunc("GET /api/records", s.auth(s.listRecords))
	mux.HandleFunc("POST /api/records", s.auth(s.addRecord))
	mux.HandleFunc("GET /api/records/{id}", s.auth(s.getRecord))
	mux.HandleFunc("PUT /api/records/{id}", s.auth(s.updateRecord))
	mux.HandleFunc("DELETE /api/records/{id}", s.auth(s.deleteRecord))
	mux.HandleFunc("POST /api/generate", s.auth(s.generate))
	mux.HandleFunc("POST /api/master-password", s.auth(s.changeMaster))
	mux.HandleFunc("POST /api/settings", s.auth(s.settings))
	mux.HandleFunc("GET /api/export", s.auth(s.export))

	s.handler = s.secure(mux)
	return s
}

func (s *Server) Handler() http.Handler { return s.handler }

// Sweep вызывается по таймеру из main: закрывает хранилище по таймауту,
// даже если браузер давно закрыли и запросов нет.
func (s *Server) Sweep() {
	s.svc.LockIfExpired()
	if !s.svc.Unlocked() {
		s.sessions.clear()
	}
}

// secure добавляет заголовки безопасности, ограничивает размер тела
// запроса и отсекает обращения с чужим Host.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.allowedHost(r.Host) {
			http.Error(w, "запрос с недопустимым адресом", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "+
				"img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	})
}

// allowedHost пропускает только локальные адреса. Без этой проверки чужой
// сайт мог бы увести браузер пользователя на наш порт через подмену DNS.
func (s *Server) allowedHost(host string) bool {
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	if port != s.port {
		return false
	}
	switch strings.ToLower(h) {
	case "127.0.0.1", "localhost", "::1", "[::1]":
		return true
	}
	return false
}

// auth пропускает запрос, только если есть действующий токен сессии и
// хранилище всё ещё открыто.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Vault-Session")
		if !s.sessions.valid(token) {
			writeErr(w, http.StatusUnauthorized, "нужно открыть хранилище")
			return
		}
		if err := s.svc.Touch(); err != nil {
			s.sessions.clear()
			writeErr(w, http.StatusUnauthorized, "хранилище заблокировано")
			return
		}
		next(w, r)
	}
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.Status())
}

type passwordRequest struct {
	Password string `json:"password"`
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	// Браузер указывает Origin. Клиент без Origin должен отправить JSON,
	// который браузер не может послать с другого сайта без CORS preflight.
	if origins := r.Header.Values("Origin"); len(origins) != 0 &&
		(len(origins) != 1 || !strings.EqualFold(origins[0], "http://"+r.Host)) {
		writeErr(w, http.StatusForbidden, "недопустимый источник запроса")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeErr(w, http.StatusUnsupportedMediaType, "ожидался Content-Type application/json")
		return
	}
	var req passwordRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.svc.Create(req.Password); err != nil {
		writeServiceErr(w, err)
		return
	}
	s.startSession(w)
}

func (s *Server) unlock(w http.ResponseWriter, r *http.Request) {
	var req passwordRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.svc.Unlock(req.Password); err != nil {
		writeServiceErr(w, err)
		return
	}
	s.startSession(w)
}

func (s *Server) startSession(w http.ResponseWriter) {
	token, err := s.sessions.start()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "не удалось создать сессию")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (s *Server) lock(w http.ResponseWriter, r *http.Request) {
	s.svc.Lock()
	s.sessions.clear()
	writeJSON(w, http.StatusOK, map[string]bool{"locked": true})
}

func (s *Server) listRecords(w http.ResponseWriter, r *http.Request) {
	records, err := s.svc.List(r.URL.Query().Get("q"))
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, records)
}

func (s *Server) getRecord(w http.ResponseWriter, r *http.Request) {
	record, err := s.svc.Get(r.PathValue("id"))
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) addRecord(w http.ResponseWriter, r *http.Request) {
	var rec vault.Record
	if !readJSON(w, r, &rec) {
		return
	}
	created, err := s.svc.Add(rec)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, created)
}

func (s *Server) updateRecord(w http.ResponseWriter, r *http.Request) {
	var rec vault.Record
	if !readJSON(w, r, &rec) {
		return
	}
	rec.ID = r.PathValue("id")
	updated, err := s.svc.Update(rec)
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteRecord(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.Delete(r.PathValue("id")); err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) generate(w http.ResponseWriter, r *http.Request) {
	var opts pwgen.Options
	if !readJSON(w, r, &opts) {
		return
	}
	password, err := pwgen.Generate(opts)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"password": password})
}

func (s *Server) changeMaster(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.svc.ChangeMasterPassword(req.Old, req.New); err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"changed": true})
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TimeoutMin int `json:"timeout_min"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.svc.SetTimeout(req.TimeoutMin); err != nil {
		writeServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.svc.Status())
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	data, err := s.svc.Export()
	if err != nil {
		writeServiceErr(w, err)
		return
	}
	name := "vault-" + time.Now().Format("2006-01-02") + ".dat"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Write(data)
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	// Читаем всё тело: иначе валидный префикс скрывает хвост и превышение лимита.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "размер запроса превышает 1 МиБ")
		} else {
			writeErr(w, http.StatusBadRequest, "не удалось прочитать запрос")
		}
		return false
	}
	if err := json.Unmarshal(body, dst); err != nil {
		writeErr(w, http.StatusBadRequest, "не удалось разобрать запрос")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, map[string]string{"error": message})
}

// writeServiceErr переводит ошибки сервиса в коды ответа.
func writeServiceErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, vault.ErrLocked):
		writeErr(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, vault.ErrUnlockInProgress):
		writeErr(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, vault.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}
