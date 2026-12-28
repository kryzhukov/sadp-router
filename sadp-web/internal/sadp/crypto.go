package sadp

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// SADP protects write commands with a password digest. Firmware that
// advertises Salt/Salt2 uses the salted SHA-256 + MD5 chain below; older
// firmware without a salt uses MD5(password) directly. These values are
// derived from the original Sadp.dll (CIsDiscovery::CreateDigest).
func createDigest(username, password, salt, salt2 string) []byte {
	if salt == "" {
		sum := md5.Sum([]byte(password))
		return sum[:]
	}
	inner := sha256Hex(username + salt + password)
	if salt2 == "" {
		sum := md5.Sum([]byte(inner))
		return sum[:]
	}
	outer := sha256Hex(username + salt2 + inner)
	sum := md5.Sum([]byte(outer))
	return sum[:]
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func aesECBEncrypt(key, plain []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("AES-128 key must be 16 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(plain)%aes.BlockSize != 0 {
		padded := make([]byte, (len(plain)/aes.BlockSize+1)*aes.BlockSize)
		copy(padded, plain)
		plain = padded
	}
	out := make([]byte, len(plain))
	for i := 0; i < len(plain); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], plain[i:i+aes.BlockSize])
	}
	return out, nil
}

// updatePassword returns the <Password> value and whether the salted AES form
// (Password bSalt="true") must be used. uuid is the ASCII operation UUID, as
// in the original CIsDiscovery::SendUpdatePacket.
func updatePassword(username, password, salt, salt2, uuid string) (string, bool, error) {
	digest := createDigest(username, password, salt, salt2)
	if salt == "" {
		return base64.StdEncoding.EncodeToString(digest), false, nil
	}
	plain := make([]byte, 64)
	copy(plain, digest)
	plain[16] = ';'
	copy(plain[17:], uuid)
	ct, err := aesECBEncrypt(digest, plain)
	if err != nil {
		return "", true, err
	}
	return base64.StdEncoding.EncodeToString(ct), true, nil
}

// activationSession holds the RSA key generated for one exchangecode/activate
// sequence. The device encrypts a random key block with the public key; the
// private key recovers it and the first 16 bytes become the AES-128-ECB key.
type activationSession struct {
	key       *rsa.PrivateKey
	publicB64 string
}

func newActivationSession() (*activationSession, error) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	der := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	return &activationSession{
		key:       key,
		publicB64: base64.StdEncoding.EncodeToString(der),
	}, nil
}

func (a *activationSession) random(exchangeCodeB64 string) ([]byte, error) {
	raw := strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', ' ', '\t':
			return -1
		}
		return r
	}, exchangeCodeB64)
	cipherText, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("exchange code is not base64: %w", err)
	}
	random, err := rsa.DecryptPKCS1v15(rand.Reader, a.key, cipherText)
	if err != nil {
		return nil, fmt.Errorf("RSA decrypt exchange code: %w", err)
	}
	if len(random) < 16 {
		return nil, errors.New("exchange code decrypted to fewer than 16 bytes")
	}
	return random, nil
}

func encryptPasswordWithRandom(random []byte, password string) (string, error) {
	plain := make([]byte, 32)
	copy(plain[:16], random[:16])
	copy(plain[16:], password)
	ct, err := aesECBEncrypt(random[:16], plain)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

func encryptAnswerWithRandom(random []byte, answer string) (string, error) {
	ct, err := aesECBEncrypt(random[:16], []byte(answer))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

func (a *activationSession) password(exchangeCodeB64, password string) (string, error) {
	random, err := a.random(exchangeCodeB64)
	if err != nil {
		return "", err
	}
	return encryptPasswordWithRandom(random, password)
}
