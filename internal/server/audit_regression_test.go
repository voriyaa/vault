package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCreateJSONFramingAndSize(t *testing.T) {
	valid := `{"password":"` + master + `"}`
	const limit = 1 << 20
	cases := []struct {
		name, body string
		status     int
	}{
		{"valid", valid, http.StatusOK},
		{"whitespace", valid + " \r\n\t", http.StatusOK},
		{"exact limit", valid + strings.Repeat(" ", limit-len(valid)), http.StatusOK},
		{"trailing number", valid + "0", http.StatusBadRequest},
		{"second object", valid + "{}", http.StatusBadRequest},
		{"trailing text", valid + "TRAILING", http.StatusBadRequest},
		{"empty", "", http.StatusBadRequest},
		{"truncated", `{"password":`, http.StatusBadRequest},
		{"oversized whitespace", valid + strings.Repeat(" ", limit-len(valid)+1), http.StatusRequestEntityTooLarge},
		{"oversized value", `{"password":"` + strings.Repeat("a", limit) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, svc := newTestServer(t)
			rec := do(t, s, "POST", "/api/create", "", tc.body)
			if rec.Code != tc.status {
				t.Errorf("код %d, ожидали %d", rec.Code, tc.status)
			}
			if tc.status != http.StatusOK && (svc.Exists() || svc.Unlocked()) {
				t.Fatal("отклонённый запрос создал или открыл хранилище")
			}
		})
	}
}

func TestCreateChecksRequestSource(t *testing.T) {
	const local = "http://" + testHost
	cases := []struct {
		name        string
		origins     []string
		contentType string
		status      int
	}{
		{"same origin", []string{local}, "application/json; charset=utf-8", http.StatusOK},
		{"local client without origin", nil, "application/json", http.StatusOK},
		{"foreign origin", []string{"https://example.invalid"}, "application/json", http.StatusForbidden},
		{"opaque origin", []string{"null"}, "application/json", http.StatusForbidden},
		{"multiple origins", []string{local, "https://example.invalid"}, "application/json", http.StatusForbidden},
		{"plain text", nil, "text/plain", http.StatusUnsupportedMediaType},
		{"missing content type", nil, "", http.StatusUnsupportedMediaType},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, svc := newTestServer(t)
			req := httptest.NewRequest(http.MethodPost, local+"/api/create", strings.NewReader(`{"password":"`+master+`"}`))
			for _, origin := range tc.origins {
				req.Header.Add("Origin", origin)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.status || svc.Exists() != (tc.status == http.StatusOK) {
				t.Fatalf("код %d, файл создан: %v, ожидали код %d", rec.Code, svc.Exists(), tc.status)
			}
			t.Logf("HTTP %d, файл создан: %v", rec.Code, svc.Exists())
		})
	}
}
