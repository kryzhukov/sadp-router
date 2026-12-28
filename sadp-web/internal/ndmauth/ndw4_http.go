package ndmauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"time"
)

type ndw4SignatureData struct {
	Signature string `json:"signature"`
}

func ndw4HeaderData(resp *http.Response) (string, bool) {
	for _, value := range []string{resp.Header.Get("X-NDM-Data"), resp.Header.Get("X-Ndm-Data")} {
		if value != "" {
			return value, true
		}
	}
	return "", false
}

func decodeNDW4Data(raw string, target any) error {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(decoded, target)
}

func (v *Validator) ndw4Request(ctx context.Context, client *http.Client, method, body, origin, originHost, endpoint string) (*http.Response, error) {
	var reader io.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	if originHost != "" {
		req.Host = originHost
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
		req.Header.Set("Referer", origin+"/")
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return client.Do(req)
}

func (v *Validator) authenticateNDW4(login, password, origin, originHost string) bool {
	if v.authenticateNDW4At(login, password, origin, originHost, v.endpoint) {
		return true
	}
	// A Web Panel with security-level public rejects plain HTTP /auth with
	// 403 "insufficient security level", even for a loopback request.  The
	// same service is available over HTTPS with the router's self-signed
	// certificate, so retry there before declaring the credentials invalid.
	if alt, ok := httpEndpointForHost(v.endpoint, originHost); ok {
		if v.authenticateNDW4At(login, password, origin, originHost, alt) {
			return true
		}
	}
	return false
}

func httpEndpointForHost(endpoint, originHost string) (string, bool) {
	if originHost == "" {
		return "", false
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.Host == originHost {
		return "", false
	}
	u.Host = originHost
	return u.String(), true
}

func (v *Validator) authenticateNDW4At(login, password, origin, originHost, endpoint string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 8 * time.Second, Jar: jar}

	// The Web Panel starts with a GET to obtain the NDW4 session cookie and
	// the advertised endpoint/data; some NDMS builds require that cookie on
	// the following JSON phases.
	resp, err := v.ndw4Request(ctx, client, http.MethodGet, "", origin, originHost, endpoint)
	if err != nil {
		log.Printf("auth: NDM NDW4 GET failed: %v", err)
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	clientNonce := make([]byte, 16)
	if _, err := rand.Read(clientNonce); err != nil {
		return false
	}
	clientNonceB64 := base64.StdEncoding.EncodeToString(clientNonce)

	phase1, _ := json.Marshal(map[string]string{"login": login, "nonce": clientNonceB64})
	resp, err = v.ndw4Request(ctx, client, http.MethodPost, string(phase1), origin, originHost, endpoint)
	if err != nil {
		log.Printf("auth: NDM NDW4 phase 1 failed: %v", err)
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return true
	}
	if resp.StatusCode != http.StatusUnauthorized {
		log.Printf("auth: NDM NDW4 phase 1 returned HTTP %d", resp.StatusCode)
		return false
	}
	raw, ok := ndw4HeaderData(resp)
	if !ok {
		return false
	}
	var data ndw4ServerData
	if err := decodeNDW4Data(raw, &data); err != nil || data.Salt == "" || data.Nonce == "" || data.Iter == 0 || data.Memcost == 0 {
		log.Printf("auth: NDM NDW4 phase 1 data is incomplete")
		return false
	}
	// Bound server-controlled Argon2 parameters; the router uses small values
	// (iter=2, memcost=8) and a malicious local endpoint must not cause a
	// multi-gigabyte allocation.
	if data.Iter > 16 || data.Memcost > 1<<20 {
		log.Printf("auth: NDM NDW4 phase 1 parameters out of range")
		return false
	}
	clientKey, storedKey, serverKey, authMessage := ndw4Proof(login, password, clientNonceB64, data)
	clientProof := xorBytes(clientKey, hmacSHA3(storedKey, []byte(authMessage)))
	if clientProof == nil {
		return false
	}

	phase2, _ := json.Marshal(map[string]string{
		"login": login,
		"nonce": data.Nonce,
		"proof": base64.StdEncoding.EncodeToString(clientProof),
	})
	resp, err = v.ndw4Request(ctx, client, http.MethodPost, string(phase2), origin, originHost, endpoint)
	if err != nil {
		log.Printf("auth: NDM NDW4 phase 2 failed: %v", err)
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return true
	}
	raw, ok = ndw4HeaderData(resp)
	if !ok {
		log.Printf("auth: NDM NDW4 phase 2 returned HTTP %d without data", resp.StatusCode)
		return false
	}
	var sig ndw4SignatureData
	if err := decodeNDW4Data(raw, &sig); err != nil || sig.Signature == "" {
		log.Printf("auth: NDM NDW4 phase 2 signature is incomplete")
		return false
	}
	phase3Proof, valid := ndw4Phase3Proof(sig.Signature, clientKey, storedKey, serverKey, authMessage)
	if !valid {
		log.Printf("auth: NDM NDW4 server signature verification failed")
		return false
	}

	phase3, _ := json.Marshal(map[string]string{
		"login":           login,
		"nonce":           data.Nonce,
		"signature-proof": base64.StdEncoding.EncodeToString(phase3Proof),
	})
	resp, err = v.ndw4Request(ctx, client, http.MethodPost, string(phase3), origin, originHost, endpoint)
	if err != nil {
		log.Printf("auth: NDM NDW4 phase 3 failed: %v", err)
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("auth: NDM rejected login %q with HTTP %d (NDW4 phase 3)", login, resp.StatusCode)
		return false
	}
	return true
}
