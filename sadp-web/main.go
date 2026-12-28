package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sadp-web/internal/ndmauth"
	"sadp-web/internal/sadp"
)

//go:embed web/index.html
var webAssets embed.FS

var version = "0.4.0"

type server struct {
	scanner *sadp.Scanner
	started time.Time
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
		auth        = flag.String("auth", "", `HTTP Basic auth: "user:password" or "router" (Keenetic CLI users)`)
		authURL     = flag.String("auth-url", "http://127.0.0.1/auth", "Keenetic NDM /auth endpoint for -auth router")
		showVersion = flag.Bool("version", false, "print version and exit")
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
	srv := &server{scanner: sc, started: time.Now()}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /api/status", srv.apiStatus)
	mux.HandleFunc("GET /api/devices", srv.apiDevices)
	mux.HandleFunc("POST /api/scan", srv.apiScan)
	mux.HandleFunc("POST /api/device/action", srv.apiDeviceAction)
	mux.HandleFunc("GET /api/export.json", srv.apiExportJSON)
	mux.HandleFunc("GET /api/export.csv", srv.apiExportCSV)
	mux.HandleFunc("GET /", srv.index)

	handler := http.Handler(mux)
	if *auth == "router" {
		handler = routerBasicAuth(handler, ndmauth.New(*authURL))
		log.Printf("auth: Keenetic CLI users via %s", *authURL)
	} else if *auth != "" {
		user, pass, ok := strings.Cut(*auth, ":")
		if !ok || user == "" {
			log.Fatal("auth must be user:password or router")
		}
		handler = basicAuth(handler, user, pass)
	}
	handler = logging(securityHeaders(handler))

	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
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

func basicAuth(next http.Handler, user, pass string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(p), []byte(pass)) == 1
		if !ok || !userOK || !passOK {
			challenge(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// routerBasicAuth accepts the same usernames and passwords as the router's CLI
// and Web Panel. Credentials are verified through the local NDM auth service;
// this process never stores the password.
func routerBasicAuth(next http.Handler, v *ndmauth.Validator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u == "" || !v.Check(u, p) {
			challenge(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="SADP Router (Keenetic CLI)"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
}

type deviceActionRequest struct {
	Action      string                `json:"action"`
	MAC         string                `json:"mac"`
	MACs        []string              `json:"macs"`
	Password    string                `json:"password"`
	NewPassword string                `json:"new_password"`
	Code        string                `json:"code"`
	Questions   []sadp.QuestionAnswer `json:"questions"`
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

func (s *server) apiDeviceAction(w http.ResponseWriter, r *http.Request) {
	var req deviceActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	readOnly := req.Action == "questions"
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
		var reply *sadp.CommandReply
		var err error
		switch req.Action {
		case "update":
			reply, err = s.scanner.UpdateNetwork(ctx, dev, req.Password, *req.Update)
		case "activate":
			reply, err = s.scanner.Activate(ctx, dev, req.Password)
		case "reset":
			reply, err = s.scanner.ResetByCode(ctx, dev, req.Code)
		case "reset-questions":
			reply, err = s.scanner.ResetByQuestions(ctx, dev, req.NewPassword, req.Questions)
		case "questions":
			reply, err = s.scanner.SecurityQuestions(ctx, dev)
		default:
			cancel()
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action"})
			return
		}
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
