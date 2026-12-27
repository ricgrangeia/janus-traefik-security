package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Time-based codes as in RFC 6238, with the values every authenticator app uses by default.
const (
	totpPeriod     = 30 // seconds
	totpDigits     = 6
	totpModulo     = 1_000_000
	totpSkew       = 1  // periods accepted before and after the current one
	totpSecretLen  = 20 // bytes
	totpMinKeySize = 16 // bytes, the minimum of RFC 4226
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random secret, in the base32 form authenticator apps expect.
func NewTOTPSecret() (string, error) {
	b := make([]byte, totpSecretLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return totpEncoding.EncodeToString(b), nil
}

// TOTPURL returns the address authenticator apps read from a QR code.
func TOTPURL(secret string) string {
	return "otpauth://totp/Janus:admin?" + url.Values{"secret": {secret}, "issuer": {"Janus"}}.Encode()
}

// totpVerifier checks codes and accepts each one only once.
type totpVerifier struct {
	key []byte
	now func() time.Time

	mu       sync.Mutex
	lastStep int64 // period of the last accepted code
}

func newTOTPVerifier(secret string) (*totpVerifier, error) {
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(secret))
	key, err := totpEncoding.DecodeString(clean)
	if err != nil {
		return nil, errors.New("the secret is not valid base32")
	}
	if len(key) < totpMinKeySize {
		return nil, errors.New("the secret is too short")
	}
	return &totpVerifier{key: key, now: time.Now}, nil
}

// verify reports whether code is valid now and was not used before.
func (v *totpVerifier) verify(code string) bool {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	current := v.now().Unix() / totpPeriod
	for step := max(current-totpSkew, v.lastStep+1); step <= current+totpSkew; step++ {
		if subtle.ConstantTimeCompare([]byte(code), []byte(totpCode(v.key, step))) == 1 {
			v.lastStep = step
			return true
		}
	}
	return false
}

func totpCode(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, n%totpModulo)
}
