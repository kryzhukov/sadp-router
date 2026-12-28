package ndmauth

import (
	"crypto/hmac"
	"encoding/base64"
	"hash"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/sha3"
)

const (
	ndw4ClientKeyLabel = "NDW4 Interactive Client Key"
	ndw4ServerKeyLabel = "NDW4 Interactive Server Key"
)

type ndw4ServerData struct {
	Salt    string `json:"salt"`
	Nonce   string `json:"nonce"`
	Iter    uint32 `json:"iter"`
	Memcost uint32 `json:"memcost"`
}

type ndw4Phase2Data struct {
	Signature string `json:"signature"`
}

func hmacSHA3(key, message []byte) []byte {
	mac := hmac.New(func() hash.Hash { return sha3.New512() }, key)
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

func sha3Sum(message []byte) []byte {
	sum := sha3.Sum512(message)
	return sum[:]
}

func xorBytes(a, b []byte) []byte {
	if len(a) != len(b) {
		return nil
	}
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// ndw4Proof derives the NDW4 interactive proof used by current NDMS Web
// Panels: Argon2id over the password, then an HMAC-SHA3-512 challenge
// exchange.  clientNonceB64 is the nonce sent in phase 1 and data is the
// decoded X-NDM-Data object returned by the router.
func ndw4Proof(login, password, clientNonceB64 string, data ndw4ServerData) (clientKey, storedKey, serverKey []byte, authMessage string) {
	salt, err := base64.StdEncoding.DecodeString(data.Salt)
	if err != nil {
		return nil, nil, nil, ""
	}
	key := argon2.IDKey([]byte(password), salt, data.Iter, data.Memcost, 1, 64)
	clientKey = hmacSHA3(key, []byte(ndw4ClientKeyLabel))
	storedKey = sha3Sum(clientKey)
	serverKey = hmacSHA3(key, []byte(ndw4ServerKeyLabel))
	parts := []string{
		"login1=" + login + ",nonce1=" + clientNonceB64,
		"iter2=" + u32(data.Iter) + ",memcost2=" + u32(data.Memcost) + ",nonce2=" + data.Nonce + ",salt2=" + data.Salt,
		"login3=" + login + ",nonce3=" + data.Nonce,
	}
	authMessage = strings.Join(parts, ";")
	return clientKey, storedKey, serverKey, authMessage
}

func ndw4ClientProof(login, password, clientNonceB64 string, data ndw4ServerData) []byte {
	clientKey, storedKey, _, authMessage := ndw4Proof(login, password, clientNonceB64, data)
	if clientKey == nil {
		return nil
	}
	return xorBytes(clientKey, hmacSHA3(storedKey, []byte(authMessage)))
}

func ndw4Phase3Proof(signatureB64 string, clientKey, storedKey, serverKey []byte, authMessage string) ([]byte, bool) {
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return nil, false
	}
	expected := hmacSHA3(serverKey, []byte(authMessage))
	if !hmac.Equal(signature, expected) {
		return nil, false
	}
	msg := authMessage + ";signature4=" + signatureB64
	return xorBytes(clientKey, hmacSHA3(storedKey, []byte(msg))), true
}

func u32(v uint32) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = digits[v%10]
		v /= 10
	}
	return string(b[i:])
}
