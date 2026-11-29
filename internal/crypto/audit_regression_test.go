package crypto

import "testing"

func TestArgon2ParameterBounds(t *testing.T) {
	cases := []struct {
		name   string
		params Params
		valid  bool
	}{
		{"default", DefaultParams(), true},
		{"minimum", Params{1, 16 * 1024, 1}, true},
		{"maximum", Params{10, 256 * 1024, 16}, true},
		{"zero time", Params{0, 64 * 1024, 4}, false},
		{"low memory", Params{3, 16*1024 - 1, 4}, false},
		{"zero threads", Params{3, 64 * 1024, 0}, false},
		{"high time", Params{11, 64 * 1024, 4}, false},
		{"high memory", Params{3, 256*1024 + 1, 4}, false},
		{"high threads", Params{3, 64 * 1024, 17}, false},
		{"untrusted header", Params{^uint32(0), ^uint32(0), 255}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.params.Valid(); got != tc.valid {
				t.Fatalf("Valid = %v, ожидали %v", got, tc.valid)
			}
			// Неподдерживаемые значения должны отклоняться до запуска Argon2id.
			if !tc.valid {
				key, err := DeriveKey("test-password", make([]byte, SaltSize), tc.params)
				if err == nil || key != nil {
					t.Fatal("недопустимые параметры приняты")
				}
			}
		})
	}
}
