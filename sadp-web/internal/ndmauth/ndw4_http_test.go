package ndmauth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNDW4Flow(t *testing.T) {
	const password = "secret"
	const salt = "GvBIusSaUB3HTDq4EFMAaQ=="
	const serverNonce = "server-nonce"
	var phase int
	var clientNonce string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("X-NDM-Data", "e30=")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch phase {
		case 0:
			phase++
			clientNonce = body["nonce"]
			data := ndw4ServerData{Salt: salt, Nonce: serverNonce, Iter: 2, Memcost: 8}
			raw, _ := json.Marshal(data)
			w.Header().Set("X-NDM-Data", base64.StdEncoding.EncodeToString(raw))
			w.WriteHeader(http.StatusUnauthorized)
		case 1:
			phase++
			// The real server signs with the account password, independent of
			// the proof supplied by the client.
			_, _, serverKey, authMessage := ndw4Proof("admin", password, clientNonce, ndw4ServerData{
				Salt: salt, Nonce: serverNonce, Iter: 2, Memcost: 8,
			})
			sig := hmacSHA3(serverKey, []byte(authMessage))
			raw, _ := json.Marshal(ndw4SignatureData{Signature: base64.StdEncoding.EncodeToString(sig)})
			w.Header().Set("X-NDM-Data", base64.StdEncoding.EncodeToString(raw))
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			phase++
			data := ndw4ServerData{Salt: salt, Nonce: serverNonce, Iter: 2, Memcost: 8}
			clientKey, storedKey, serverKey, authMessage := ndw4Proof("admin", password, clientNonce, data)
			_ = clientKey
			sig := base64.StdEncoding.EncodeToString(hmacSHA3(serverKey, []byte(authMessage)))
			want, ok := ndw4Phase3Proof(sig, clientKey, storedKey, serverKey, authMessage)
			if !ok || body["signature-proof"] != base64.StdEncoding.EncodeToString(want) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	v := New(srv.URL)
	if !v.Check("admin", password) {
		t.Fatal("valid NDW4 credentials were rejected")
	}
	phase = 0
	clientNonce = ""
	v2 := New(srv.URL)
	if v2.Check("admin", "wrong") {
		t.Fatal("invalid NDW4 credentials were accepted")
	}
}
