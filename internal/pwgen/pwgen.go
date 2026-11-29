// Package pwgen генерирует случайные пароли.
package pwgen

import (
	"crypto/rand"
	"errors"
	"math/big"
)

const (
	MinLength = 8
	MaxLength = 64

	lower   = "abcdefghijkmnopqrstuvwxyz"
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digits  = "23456789"
	symbols = "!@#$%^&*()-_=+[]{}<>?,."
)

// Из наборов убраны символы, которые путаются при переписывании руками:
// l, I, 1, O, 0.

// Options — настройки генератора. Строчные буквы включены всегда, иначе при
// снятых галочках генерировать нечего.
type Options struct {
	Length  int
	Upper   bool
	Digits  bool
	Symbols bool
}

// Generate возвращает случайный пароль. Символы выбираются из системного
// источника случайности, math/rand здесь не используется.
func Generate(o Options) (string, error) {
	if o.Length < MinLength || o.Length > MaxLength {
		return "", errors.New("длина пароля должна быть от 8 до 64 символов")
	}

	alphabet := lower
	var required []string
	if o.Upper {
		alphabet += upper
		required = append(required, upper)
	}
	if o.Digits {
		alphabet += digits
		required = append(required, digits)
	}
	if o.Symbols {
		alphabet += symbols
		required = append(required, symbols)
	}

	out := make([]byte, 0, o.Length)
	// Сначала по одному символу из каждого выбранного набора, чтобы пароль
	// гарантированно подходил под требования сайтов.
	for _, set := range required {
		ch, err := pick(set)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	for len(out) < o.Length {
		ch, err := pick(alphabet)
		if err != nil {
			return "", err
		}
		out = append(out, ch)
	}
	if err := shuffle(out); err != nil {
		return "", err
	}
	return string(out), nil
}

func pick(set string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
	if err != nil {
		return 0, err
	}
	return set[n.Int64()], nil
}

// shuffle перемешивает пароль, иначе первые символы всегда шли бы в одном
// и том же порядке наборов.
func shuffle(b []byte) error {
	for i := len(b) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return err
		}
		j := n.Int64()
		b[i], b[j] = b[j], b[i]
	}
	return nil
}
