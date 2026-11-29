package pwgen

import (
	"strings"
	"testing"
)

func TestLength(t *testing.T) {
	for _, n := range []int{8, 16, 64} {
		p, err := Generate(Options{Length: n, Upper: true, Digits: true})
		if err != nil {
			t.Fatal(err)
		}
		if len([]byte(p)) != n {
			t.Fatalf("длина пароля %d, ожидали %d", len(p), n)
		}
	}
}

func TestLengthLimits(t *testing.T) {
	if _, err := Generate(Options{Length: 7}); err == nil {
		t.Fatal("пароль короче 8 символов не должен создаваться")
	}
	if _, err := Generate(Options{Length: 65}); err == nil {
		t.Fatal("пароль длиннее 64 символов не должен создаваться")
	}
}

func TestOnlySelectedSets(t *testing.T) {
	p, err := Generate(Options{Length: 32})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(p, digits+symbols+upper) {
		t.Fatalf("в пароле %q есть символы из невыбранных наборов", p)
	}
}

func TestSelectedSetsPresent(t *testing.T) {
	p, err := Generate(Options{Length: 20, Upper: true, Digits: true, Symbols: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]string{"заглавные": upper, "цифры": digits, "символы": symbols} {
		if !strings.ContainsAny(p, set) {
			t.Fatalf("в пароле %q нет набора %s", p, name)
		}
	}
}

// Повторов быть не должно: если бы генератор брал случайность из
// предсказуемого источника, совпадения нашлись бы быстро.
func TestNoRepeats(t *testing.T) {
	seen := make(map[string]bool, 10000)
	for i := 0; i < 10000; i++ {
		p, err := Generate(Options{Length: 16, Upper: true, Digits: true})
		if err != nil {
			t.Fatal(err)
		}
		if seen[p] {
			t.Fatalf("пароль %q сгенерирован дважды", p)
		}
		seen[p] = true
	}
}
