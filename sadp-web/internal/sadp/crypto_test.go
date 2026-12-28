package sadp

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestAES128ECBKnownVector(t *testing.T) {
	key, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	plain, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	got, err := aesECBEncrypt(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != "69c4e0d86a7b0430d8cdb78070b4c55a" {
		t.Fatalf("AES-128-ECB = %x", got)
	}
}

func TestUpdatePasswordUnsalted(t *testing.T) {
	got, salted, err := updatePassword("admin", "admin123", "", "", "UUID")
	if err != nil {
		t.Fatal(err)
	}
	if salted {
		t.Fatal("unsalted device must not use bSalt")
	}
	want := base64.StdEncoding.EncodeToString(createDigest("admin", "admin123", "", ""))
	if got != want {
		t.Fatalf("password = %q, want %q", got, want)
	}
}

func TestUpdatePasswordSaltedShape(t *testing.T) {
	got, salted, err := updatePassword("admin", "admin123", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "", "11111111-2222-3333-4444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	if !salted {
		t.Fatal("salted device must use bSalt")
	}
	raw, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 64 {
		t.Fatalf("salted ciphertext is %d bytes, want 64", len(raw))
	}
}

func TestActivationPasswordRoundTrip(t *testing.T) {
	s, err := newActivationSession()
	if err != nil {
		t.Fatal(err)
	}
	random := make([]byte, 64)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	code, err := rsa.EncryptPKCS1v15(rand.Reader, &s.key.PublicKey, random)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := s.password(base64.StdEncoding.EncodeToString(code), "admin123")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32 {
		t.Fatalf("activation ciphertext is %d bytes, want 32", len(raw))
	}
	block, err := aes.NewCipher(random[:16])
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 32)
	for i := 0; i < len(raw); i += 16 {
		block.Decrypt(plain[i:i+16], raw[i:i+16])
	}
	if string(plain[:16]) != string(random[:16]) {
		t.Fatal("first AES block does not carry the random prefix")
	}
	if string(plain[16:]) != "admin123"+string(make([]byte, 8)) {
		t.Fatalf("password block = %q", plain[16:])
	}
}

func TestDigestSaltedChain(t *testing.T) {
	salt := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	salt2 := "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	inner := sha256Hex("admin" + salt + "pass")
	outer := sha256Hex("admin" + salt2 + inner)
	want := createDigest("admin", "pass", salt, salt2)
	if hex.EncodeToString(want) != hex.EncodeToString(md5Bytes(outer)) {
		t.Fatalf("salted digest mismatch")
	}
}

func md5Bytes(s string) []byte {
	sum := md5.Sum([]byte(s))
	return sum[:]
}

func TestAnswerEncryptionLength(t *testing.T) {
	random := make([]byte, 64)
	enc, err := encryptAnswerWithRandom(random, "blue")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)%16 != 0 || len(raw) == 0 {
		t.Fatalf("answer ciphertext is %d bytes", len(raw))
	}
	block, err := aes.NewCipher(random[:16])
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 16 {
		block.Decrypt(plain[i:i+16], raw[i:i+16])
	}
	if string(plain[:4]) != "blue" || plain[4] != 0 {
		t.Fatalf("answer plaintext = %q", plain)
	}
}
