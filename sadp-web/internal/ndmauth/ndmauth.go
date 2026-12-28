// Package ndmauth validates Web UI credentials against the Keenetic NDM
// authentication service that serves the router's own CLI/web accounts.
//
// Current NDMS builds advertise NDW4 (x-ndw4-interactive) and ignore the
// legacy NDW2 proof.  NDW4 performs an Argon2id password derivation followed
// by an HMAC-SHA3-512 challenge exchange over /auth; the password itself never
// leaves this process.  Older builds fall back to the NDW2 SHA-256 proof.
package ndmauth

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const defaultEndpoint = "http://127.0.0.1/auth"

// Successful logins are cached briefly so that one browser page load does not
// trigger an /auth round-trip for every API request.  The cache only stores a
// digest of the credentials, never the password.
const successTTL = 2 * time.Minute
const maxCacheEntries = 512

var ndw2Header = regexp.MustCompile(`x-ndw2-interactive\s+realm="([^"]*)"\s+challenge="([^"]*)"`)

// Validator checks a login/password pair against a local Keenetic NDM /auth
// endpoint.  It is safe for concurrent use.
type Validator struct {
	endpoint string
	client   *http.Client

	mu    sync.Mutex
	cache map[string]time.Time
}

// New returns a validator for endpoint.  An empty endpoint selects the local
// router service at http://127.0.0.1/auth.
func New(endpoint string) *Validator {
	if strings.TrimSpace(endpoint) == "" {
		endpoint = defaultEndpoint
	}
	return &Validator{
		endpoint: endpoint,
		client:   &http.Client{Timeout: 5 * time.Second},
		cache:    make(map[string]time.Time),
	}
}

// Check returns true when NDM accepts the credentials.
func (v *Validator) Check(login, password string, origin ...string) bool {
	if login == "" {
		return false
	}
	requestOrigin := ""
	if len(origin) > 0 {
		requestOrigin = origin[0]
	}
	key := credentialKey(login, password)
	if v.cached(key) {
		return true
	}
	if !v.authenticate(login, password, requestOrigin) {
		return false
	}
	v.store(key)
	return true
}

func (v *Validator) authenticate(login, password, origin string) bool {
	originHost := ""
	if origin != "" {
		if u, err := url.Parse(origin); err == nil {
			originHost = u.Host
		}
	}
	if v.authenticateNDW4(login, password, origin, originHost) {
		return true
	}
	return v.authenticateNDW2(login, password, origin, originHost)
}

func (v *Validator) authenticateNDW2(login, password, origin, originHost string) bool {
	if v.authenticateNDW2At(login, password, origin, originHost, v.endpoint) {
		return true
	}
	// NDM may reject loopback /auth with 403 "insufficient security level"
	// while accepting the LAN address used by the Web Panel.  Retry there.
	if alt, ok := httpEndpointForHost(v.endpoint, originHost); ok {
		return v.authenticateNDW2At(login, password, origin, originHost, alt)
	}
	return false
}

func (v *Validator) authenticateNDW2At(login, password, origin, originHost, endpoint string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 5 * time.Second, Jar: jar}
	if origin == "" {
		if u, err := url.Parse(v.endpoint); err == nil {
			origin = u.Scheme + "://" + u.Host
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	// NDM's public /auth is behind SCGI_CHECK_ORIGIN=1.  The router's Web
	// Panel sends Host/Origin of the LAN address, not 127.0.0.1; repeating
	// those headers is required for the same origin check to pass.
	if originHost != "" {
		req.Host = originHost
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// The Web Panel reads these two headers directly; the equivalent values
	// inside WWW-Authenticate are a fallback for older NDMS builds.
	realm := resp.Header.Get("X-NDM-Realm")
	challenge := resp.Header.Get("X-NDM-Challenge")
	if realm == "" || challenge == "" {
		realm, challenge = ndw2Challenge(resp.Header.Values("WWW-Authenticate"))
	}
	if realm == "" || challenge == "" {
		log.Printf("auth: NDM did not send X-NDM-Realm/X-NDM-Challenge")
		return false
	}
	proof := proof(login, realm, password, challenge)
	body, err := json.Marshal(map[string]string{"login": login, "password": proof})
	if err != nil {
		return false
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return false
	}
	if originHost != "" {
		req.Host = originHost
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
		req.Header.Set("Referer", origin+"/")
	}

	resp, err = client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Printf("auth: NDM rejected login %q with HTTP %d", login, resp.StatusCode)
		return false
	}
	return true
}

func ndw2Challenge(headers []string) (realm, challenge string) {
	for _, h := range headers {
		if m := ndw2Header.FindStringSubmatch(h); m != nil {
			return m[1], m[2]
		}
	}
	return "", ""
}

func proof(login, realm, password, challenge string) string {
	h := md5.Sum([]byte(login + ":" + realm + ":" + password))
	sum := sha256.Sum256([]byte(challenge + hex.EncodeToString(h[:])))
	return hex.EncodeToString(sum[:])
}

func credentialKey(login, password string) string {
	h := sha256.Sum256([]byte(login + "\x00" + password))
	return hex.EncodeToString(h[:])
}

func (v *Validator) cached(key string) bool {
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	exp, ok := v.cache[key]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(v.cache, key)
		return false
	}
	return true
}

func (v *Validator) store(key string) {
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= maxCacheEntries {
		for k, exp := range v.cache {
			if !now.Before(exp) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= maxCacheEntries {
			v.cache = make(map[string]time.Time)
		}
	}
	v.cache[key] = now.Add(successTTL)
}
