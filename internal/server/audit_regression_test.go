package server

import (
	"net/http"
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
