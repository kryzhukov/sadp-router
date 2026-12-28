package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"sadp-web/internal/hik"
	"sadp-web/internal/ndmauth"
	"sadp-web/internal/sadp"
	"sadp-web/internal/updatecheck"
)

//go:embed web/index.html
var webAssets embed.FS

var version = "0.6.0"

type server struct {
	scanner *sadp.Scanner
	started time.Time

	auth       *ndmauth.Validator
	authMode   string
	staticUser string
	staticPass string
	sessions   *sessionStore

	updateMu   sync.Mutex
	updateAt   time.Time
	updateInfo updatecheck.Info
}

// sessionStore keeps short-lived Web UI sessions after a successful NDM login.
// Tokens are random and never derived from the password.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]time.Time)}
}

func (s *sessionStore) issue() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(12 * time.Hour)
	s.mu.Unlock()
	return token
}

func (s *sessionStore) valid(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[token]
	if !ok || !time.Now().Before(exp) {
		delete(s.sessions, token)
		return false
	}
	return true
}

func (s *sessionStore) revoke(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

func main() {
	var (
		listen      = flag.String("listen", "0.0.0.0:8088", "HTTP listen address")
		scanSeconds = flag.Int("scan-seconds", 6, "default scan duration, seconds")
		iface       = flag.String("iface", "", "comma-separated interface names (default: all private LAN interfaces)")
		allIfaces   = flag.Bool("all-interfaces", true, "scan every up IPv4 interface (default; -private-only restricts)")
		privateOnly = flag.Bool("private-only", false, "only RFC1918 and Hikvision 192.0.0.0/24 ranges")
		autoAlias   = flag.Bool("auto-alias", false, "temporarily add 192.0.0.1/24 to a private LAN during scan")
		target      = flag.String("target", "", "test/debug host:port destination instead of LAN discovery")
		debug       = flag.Bool("debug", false, "log ignored packets and scan details")
		auth        = flag.String("auth", "", `Web UI login: "user:password" or "router" (Keenetic CLI users)`)
		authURL     = flag.String("auth-url", "http://127.0.0.1/auth", "Keenetic NDM /auth endpoint for -auth router")
		showVersion = flag.Bool("version", false, "print version and exit")
		cli         = flag.String("cli", "", "run one JSON command and exit (discover or device action)")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println("sadp-web", version)
		return
	}
	if *scanSeconds < 1 || *scanSeconds > 30 {
		log.Fatalf("scan-seconds must be 1..30")
	}

	sc := sadp.NewScanner(sadp.Options{
		Duration:    time.Duration(*scanSeconds) * time.Second,
		IfaceFilter: *iface,
		PrivateOnly: *privateOnly || !*allIfaces,
		AutoAlias:   *autoAlias,
		Debug:       *debug,
		Targets:     splitTargets(*target),
	})
	srv := &server{scanner: sc, started: time.Now(), sessions: newSessionStore()}
	if strings.TrimSpace(*cli) != "" {
		if err := srv.runCLI(*cli); err != nil {
			log.Fatal(err)
		}
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /api/auth", srv.apiAuth)
	mux.HandleFunc("POST /api/login", srv.apiLogin)
	mux.HandleFunc("POST /api/logout", srv.apiLogout)
	mux.HandleFunc("GET /api/session", srv.apiSession)
	mux.HandleFunc("GET /api/status", srv.apiStatus)
	mux.HandleFunc("GET /api/devices", srv.apiDevices)
	mux.HandleFunc("POST /api/scan", srv.apiScan)
	mux.HandleFunc("POST /api/device/action", srv.apiDeviceAction)
	mux.HandleFunc("POST /api/device/upgrade", srv.apiUpgrade)
	mux.HandleFunc("GET /api/update", srv.apiUpdate)
	mux.HandleFunc("GET /api/export.json", srv.apiExportJSON)
	mux.HandleFunc("GET /api/export.csv", srv.apiExportCSV)
	mux.HandleFunc("GET /", srv.index)

	handler := http.Handler(mux)
	switch {
	case *auth == "router":
		srv.auth = ndmauth.New(*authURL)
		srv.authMode = "router"
		handler = sessionAuth(handler, srv.sessions)
		log.Printf("auth: Keenetic Web Panel users via %s", *authURL)
	case *auth != "":
		user, pass, ok := strings.Cut(*auth, ":")
		if !ok || user == "" || pass == "" {
			log.Fatal("auth must be user:password or router")
		}
		srv.authMode = "static"
		srv.staticUser = user
		srv.staticPass = pass
		handler = sessionAuth(handler, srv.sessions)
		log.Printf("auth: static Web UI login for %q", user)
	default:
		srv.authMode = "none"
	}
	handler = logging(securityHeaders(handler))

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      30 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("sadp-web %s listening on %s (scan %ds, private-only=%v, auto-alias=%v)", version, *listen, *scanSeconds, *privateOnly || !*allIfaces, *autoAlias)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	log.Print("stopped")
}

func splitTargets(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(webAssets, "web/index.html")
	if err != nil {
		http.Error(w, "ui unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

func (s *server) apiAuth(w http.ResponseWriter, r *http.Request) {
	mode := s.authMode
	if mode == "" {
		mode = "none"
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"mode": mode})
}

func requestOrigin(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + host
}

func (s *server) apiLogin(w http.ResponseWriter, r *http.Request) {
	if s.authMode == "" || s.authMode == "none" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "login is disabled"})
		return
	}
	if r.Method != http.MethodPost {
		s.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req struct {
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if req.Login == "" || req.Password == "" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "введите логин и пароль"})
		return
	}
	ok := false
	switch s.authMode {
	case "router":
		ok = s.auth != nil && s.auth.Check(req.Login, req.Password, requestOrigin(r))
	case "static":
		ok = subtle.ConstantTimeCompare([]byte(req.Login), []byte(s.staticUser)) == 1 &&
			subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.staticPass)) == 1
	}
	if !ok {
		msg := "неверный логин или пароль"
		if s.authMode == "router" {
			msg = "неверный логин или пароль Keenetic Web Panel (нужен пользователь с тегом http; root SSH не подходит)"
		}
		s.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": msg})
		return
	}
	token := s.sessions.issue()
	if token == "" {
		s.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot create session"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "sadp_session",
		Value:    token,
		Path:     "/",
		MaxAge:   12 * 60 * 60,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	s.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) apiLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sadp_session"); err == nil {
		s.sessions.revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "sadp_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	s.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) apiSession(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

// apiUpdate reports whether a newer GitHub release exists.  The check is
// cached for 30 minutes and never downloads or installs anything.
func (s *server) apiUpdate(w http.ResponseWriter, r *http.Request) {
	const ttl = 30 * time.Minute
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	if s.updateInfo.Current == version && time.Since(s.updateAt) < ttl && r.URL.Query().Get("refresh") == "" {
		s.writeJSON(w, http.StatusOK, s.updateInfo)
		return
	}
	info := updatecheck.Check(r.Context(), updatecheck.Repository, version)
	s.updateInfo = info
	s.updateAt = time.Now()
	s.writeJSON(w, http.StatusOK, info)
}

func (s *server) apiStatus(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, s.snapshot())
}

func (s *server) apiDevices(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, s.snapshot())
}

func (s *server) apiScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Seconds int `json:"seconds"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil && err != io.EOF {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	// The UI may request a per-scan duration; the server clamps it to 1..30 s.
	if req.Seconds != 0 && (req.Seconds < 1 || req.Seconds > 30) {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "seconds must be 1..30"})
		return
	}
	duration := time.Duration(req.Seconds) * time.Second
	var err error
	if duration > 0 {
		err = s.scanner.StartWithDuration(duration)
	} else {
		err = s.scanner.Start()
	}
	if err != nil {
		if errors.Is(err, sadp.ErrBusy) {
			s.writeJSON(w, http.StatusConflict, map[string]string{"error": "scan already running"})
			return
		}
		s.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if duration > 0 {
		log.Printf("scan started (%.0fs)", duration.Seconds())
	} else {
		log.Print("scan started (default duration)")
	}
	s.writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "scanning": true})
}

func (s *server) apiExportJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Disposition", `attachment; filename="sadp-devices.json"`)
	s.writeJSON(w, http.StatusOK, s.snapshot())
}

func (s *server) apiExportCSV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sadp-devices.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ip", "mac", "model", "device_type", "serial", "firmware", "dsp", "activated", "dhcp", "http_port", "command_port", "ipv4_gateway", "ipv4_mask", "analog_channels", "digital_channels", "boot_time", "seen_via"})
	for _, d := range s.scanner.Snapshot().Devices {
		_ = cw.Write([]string{d.IP, d.MAC, d.Model, d.DeviceType, d.Serial, d.Firmware, d.DSPVersion, d.Activated, d.DHCP, d.HTTPPort, d.CommandPort, d.IPv4Gateway, d.IPv4Mask, d.AnalogChannels, d.DigitalChannels, d.BootTime, strings.Join(d.SeenVia, "|")})
	}
	cw.Flush()
}

func (s *server) snapshot() map[string]any {
	snap := s.scanner.Snapshot()
	return map[string]any{
		"version":        version,
		"uptime_seconds": int64(time.Since(s.started).Seconds()),
		"scanning":       snap.Scanning,
		"started_at":     snap.StartedAt,
		"finished_at":    snap.FinishedAt,
		"duration_ms":    snap.DurationMS,
		"devices":        snap.Devices,
		"interfaces":     snap.Interfaces,
		"errors":         snap.Errors,
		"stats":          snap.Stats,
	}
}

func (s *server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		// The UI polls /api/devices while scanning; log state-changing
		// requests only so router syslog is not flooded.
		if r.Method != http.MethodGet {
			log.Printf("%s %s %s", r.RemoteAddr, r.Method, r.URL.Path)
		}
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// sessionAuth protects the Web UI with a login form only. It never sends a
// WWW-Authenticate challenge, so a browser cannot open its native Basic Auth
// dialog for the page, favicon or any other non-API path.
func sessionAuth(next http.Handler, sessions *sessionStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/healthz", "/api/auth", "/api/login", "/api/logout":
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie("sadp_session"); err == nil && sessions.valid(c.Value) {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication required"}
`))
			return
		}
		// Unknown non-API paths (favicon, probes) are simply 404: a Basic
		// challenge here makes browsers pop up a native login dialog.
		http.NotFound(w, r)
	})
}

type deviceActionRequest struct {
	Action      string                `json:"action"`
	MAC         string                `json:"mac"`
	MACs        []string              `json:"macs"`
	Password    string                `json:"password"`
	NewPassword string                `json:"new_password"`
	Code        string                `json:"code"`
	Questions   []sadp.QuestionAnswer `json:"questions"`
	LampOn      bool                  `json:"lamp_on"`
	ScanSeconds int                   `json:"seconds"`
	FilePath    string                `json:"file"`
	Username    string                `json:"username"`
	Confirm     string                `json:"confirm"`
	Update      *sadp.UpdateRequest   `json:"update"`
}

type deviceActionResult struct {
	MAC    string `json:"mac"`
	OK     bool   `json:"ok"`
	Status string `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
	Raw    string `json:"raw,omitempty"`
}

func (s *server) waitScan() {
	for {
		if !s.scanner.Snapshot().Scanning {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// runCLI executes one JSON command from -cli. It is the non-HTTP front end for
// scripts and for checking a router without opening the Web UI.
func (s *server) runCLI(spec string) error {
	var req deviceActionRequest
	if err := json.Unmarshal([]byte(spec), &req); err != nil {
		return fmt.Errorf("invalid JSON command: %w", err)
	}
	if req.ScanSeconds != 0 && (req.ScanSeconds < 1 || req.ScanSeconds > 30) {
		return errors.New("seconds must be 1..30")
	}
	var err error
	if req.ScanSeconds > 0 {
		err = s.scanner.StartWithDuration(time.Duration(req.ScanSeconds) * time.Second)
	} else {
		err = s.scanner.Start()
	}
	if err != nil {
		return err
	}
	s.waitScan()

	if req.Action == "discover" || req.Action == "" {
		return json.NewEncoder(os.Stdout).Encode(s.snapshot())
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	readOnly := req.Action == "questions" || req.Action == "lamp"
	if !readOnly && req.Confirm != "CONFIRM" {
		return errors.New(`write commands require "confirm":"CONFIRM"`)
	}
	targets := req.MACs
	if len(targets) == 0 {
		targets = []string{req.MAC}
	}
	seen := map[string]bool{}
	var macs []string
	for _, m := range targets {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" && !seen[m] {
			seen[m] = true
			macs = append(macs, m)
		}
	}
	if len(macs) == 0 {
		return errors.New("mac or macs is required")
	}
	if (req.Action == "upgrade" || req.Action == "password") && len(macs) != 1 {
		return errors.New("upgrade and password accept exactly one device")
	}
	if req.Action == "upgrade" && req.FilePath == "" {
		return errors.New(`upgrade requires "file": an absolute path to digicap.dav`)
	}
	if req.Action == "password" && (len(req.Password) == 0 || len(req.NewPassword) < 8 || len(req.NewPassword) > 16) {
		return errors.New("password change requires the old password and a new password of 8..16 characters")
	}
	snap := s.scanner.Snapshot()
	results := make([]deviceActionResult, 0, len(macs))
	allOK := true
	for _, mac := range macs {
		var dev *sadp.Device
		for _, d := range snap.Devices {
			if strings.EqualFold(d.MAC, mac) {
				dev = &d
				break
			}
		}
		if dev == nil {
			results = append(results, deviceActionResult{MAC: mac, Error: "device not found; scan again"})
			allOK = false
			continue
		}
		if req.Action == "upgrade" {
			user := req.Username
			if user == "" {
				user = "admin"
			}
			upCtx, upCancel := context.WithTimeout(context.Background(), 30*time.Minute)
			res, err := hik.UpdateFirmware(upCtx, dev.IP, dev.HTTPPort, user, req.Password, req.FilePath)
			upCancel()
			row := deviceActionResult{MAC: dev.MAC, OK: err == nil}
			if res != nil {
				row.Status = res.Status
				if res.StatusCode != 0 {
					row.Status = fmt.Sprintf("%d %s", res.StatusCode, res.Status)
				}
			}
			if err != nil {
				row.Error = err.Error()
			}
			results = append(results, row)
			allOK = allOK && row.OK
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		reply, err := s.executeAction(ctx, req, *dev)
		cancel()
		row := deviceActionResult{MAC: dev.MAC}
		if reply != nil {
			row.OK = err == nil && reply.OK()
			row.Status = reply.Status
			row.Raw = reply.Raw
		}
		if err != nil {
			row.Error = err.Error()
		} else if reply != nil && !reply.OK() {
			row.Error = "device rejected the command: " + reply.Status
		}
		results = append(results, row)
		allOK = allOK && row.OK
	}
	if len(results) == 1 {
		return json.NewEncoder(os.Stdout).Encode(results[0])
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": allOK, "results": results})
}

const maxFirmwareBytes = 512 << 20

func (s *server) apiUpgrade(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multipart form required"})
		return
	}
	var mac, password, username, confirm string
	var firmwarePath string
	defer func() {
		if firmwarePath != "" {
			_ = os.Remove(firmwarePath)
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart body"})
			return
		}
		switch part.FormName() {
		case "mac":
			mac = strings.ToUpper(strings.TrimSpace(readPartString(part)))
		case "password":
			password = readPartString(part)
		case "username":
			username = strings.TrimSpace(readPartString(part))
		case "confirm":
			confirm = strings.TrimSpace(readPartString(part))
		case "firmware":
			f, err := os.CreateTemp("", "sadp-firmware-*")
			if err != nil {
				s.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot store upload"})
				return
			}
			firmwarePath = f.Name()
			n, err := io.Copy(f, io.LimitReader(part, maxFirmwareBytes+1))
			cerr := f.Close()
			if err != nil || cerr != nil {
				s.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot store upload"})
				return
			}
			if n == 0 || n > maxFirmwareBytes {
				s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "firmware file is empty or larger than 512 MiB"})
				return
			}
		}
	}
	if confirm != "CONFIRM" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": `confirmation "CONFIRM" is required`})
		return
	}
	if mac == "" || password == "" || firmwarePath == "" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mac, password and firmware file are required"})
		return
	}
	var dev *sadp.Device
	for _, d := range s.scanner.Snapshot().Devices {
		if strings.EqualFold(d.MAC, mac) {
			dev = &d
			break
		}
	}
	if dev == nil {
		s.writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found; scan again"})
		return
	}
	if username == "" {
		username = "admin"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	res, err := hik.UpdateFirmware(ctx, dev.IP, dev.HTTPPort, username, password, firmwarePath)
	out := map[string]any{"ok": err == nil, "mac": dev.MAC}
	if res != nil {
		out["status_code"] = res.StatusCode
		out["status"] = res.Status
	}
	if err != nil {
		out["error"] = err.Error()
		s.writeJSON(w, http.StatusOK, out)
		return
	}
	s.writeJSON(w, http.StatusOK, out)
}

func readPartString(part io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(part, 4096))
	return strings.TrimSpace(string(b))
}

// passwordCommandStatus maps the ISAPI acknowledgement to the SADP reply status.
// A successful Hikvision ISAPI answer is <statusCode>1</statusCode> with
// <statusString>OK</statusString>; the rest of the UI treats "success" as the
// only successful SADP status, so normalize it here.
func passwordCommandStatus(res *hik.Result) string {
	if res == nil {
		return "success"
	}
	if res.StatusCode == 1 || strings.EqualFold(strings.TrimSpace(res.Status), "ok") || res.Status == "" {
		return "success"
	}
	return res.Status
}

func (s *server) executeAction(ctx context.Context, req deviceActionRequest, dev sadp.Device) (*sadp.CommandReply, error) {
	switch req.Action {
	case "update":
		if req.Update == nil {
			return nil, errors.New("update settings are required")
		}
		return s.scanner.UpdateNetwork(ctx, dev, req.Password, *req.Update)
	case "activate":
		if len(req.Password) < 8 || len(req.Password) > 16 {
			return nil, errors.New("activation password must be 8..16 characters")
		}
		return s.scanner.Activate(ctx, dev, req.Password)
	case "reset":
		return s.scanner.ResetByCode(ctx, dev, req.Code, req.NewPassword)
	case "reset-questions":
		return s.scanner.ResetByQuestions(ctx, dev, req.NewPassword, req.Questions)
	case "questions":
		return s.scanner.SecurityQuestions(ctx, dev)
	case "lamp":
		return s.scanner.Lamp(ctx, dev, req.LampOn)
	case "password":
		user := req.Username
		if user == "" {
			user = "admin"
		}
		res, err := hik.ChangePassword(ctx, dev.IP, dev.HTTPPort, user, req.Password, req.NewPassword)
		if err != nil {
			return nil, err
		}
		return &sadp.CommandReply{Type: "password", Status: passwordCommandStatus(res), Raw: res.Raw}, nil
	}
	return nil, errors.New("unknown action")
}

func (s *server) apiDeviceAction(w http.ResponseWriter, r *http.Request) {
	var req deviceActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	readOnly := req.Action == "questions" || req.Action == "lamp"
	if !readOnly && req.Confirm != "CONFIRM" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": `confirmation required: send "confirm":"CONFIRM"`})
		return
	}
	macs := req.MACs
	if len(macs) == 0 && req.MAC != "" {
		macs = []string{req.MAC}
	}
	if len(macs) == 0 {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mac or macs is required"})
		return
	}
	if len(macs) > 32 {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at most 32 devices per request"})
		return
	}
	if !readOnly && req.Action != "reset" && req.Action != "reset-questions" && (req.Password == "" || len(req.Password) > 16) {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must be 1..16 characters"})
		return
	}
	if req.Action == "activate" && (len(req.Password) < 8 || len(req.Password) > 16) {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "activation password must be 8..16 characters"})
		return
	}
	if req.Action == "update" && req.Update == nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "update settings are required"})
		return
	}
	if req.Action == "reset" && strings.TrimSpace(req.Code) == "" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reset code is required"})
		return
	}
	if req.Action == "reset" && req.NewPassword != "" && (len(req.NewPassword) < 8 || len(req.NewPassword) > 16) {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new password must be 8..16 characters"})
		return
	}
	if req.Action == "reset-questions" {
		if len(req.Questions) != 3 {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "exactly three security questions are required"})
			return
		}
		if len(req.NewPassword) < 8 || len(req.NewPassword) > 16 {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "new password must be 8..16 characters"})
			return
		}
	}
	if req.Action == "password" && (len(req.Password) == 0 || len(req.NewPassword) < 8 || len(req.NewPassword) > 16) {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password change requires the old password and a new password of 8..16 characters"})
		return
	}
	if req.Action == "password" && len(macs) != 1 {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password accepts exactly one device"})
		return
	}

	devices := map[string]sadp.Device{}
	for _, d := range s.scanner.Snapshot().Devices {
		devices[strings.ToUpper(d.MAC)] = d
	}
	results := make([]deviceActionResult, 0, len(macs))
	for _, mac := range macs {
		dev, ok := devices[strings.ToUpper(strings.TrimSpace(mac))]
		if !ok {
			results = append(results, deviceActionResult{MAC: mac, Error: "device not found; scan again"})
			continue
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		reply, err := s.executeAction(ctx, req, dev)
		cancel()
		res := deviceActionResult{MAC: dev.MAC}
		if reply != nil {
			res.Status = reply.Status
			res.Raw = reply.Raw
			res.OK = err == nil && reply.OK()
		}
		if err != nil {
			res.Error = err.Error()
		} else if reply != nil && !reply.OK() {
			res.Error = "device rejected the command: " + reply.Status
		}
		if res.OK {
			res.Error = ""
		}
		results = append(results, res)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}
