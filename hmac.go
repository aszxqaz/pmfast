package pmfast

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
)

func buildHMACSignature(secretBase64URL, timestamp, method, requestPath string, bodyJSON []byte) (string, error) {
	// Match Polymarket reference clients:
	// - accept base64 or base64url secrets
	// - tolerate stray non-base64 characters
	s := strings.TrimSpace(secretBase64URL)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	s = regexp.MustCompile(`[^A-Za-z0-9+/=]`).ReplaceAllString(s, "")

	secret, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}

	msg := timestamp + method + requestPath
	if len(bodyJSON) > 0 {
		msg += string(bodyJSON)
	}

	m := hmac.New(sha256.New, secret)
	_, _ = m.Write([]byte(msg))
	// Polymarket expects url-safe base64 encoding but keeps "=" padding.
	return base64.URLEncoding.EncodeToString(m.Sum(nil)), nil
}
