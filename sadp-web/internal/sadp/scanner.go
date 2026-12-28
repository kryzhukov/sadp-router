package sadp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var ErrBusy = errors.New("scan already running")

// Iface describes an IPv4 interface considered for discovery.
type Iface struct {
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Broadcast string `json:"broadcast,omitempty"`
	Private   bool   `json:"private"`
}

type Stats struct {
	Tx      uint64 `json:"tx"`
	Rx      uint64 `json:"rx"`
	Parsed  uint64 `json:"parsed"`
	Ignored uint64 `json:"ignored"`
}

type Snapshot struct {
	Scanning   bool     `json:"scanning"`
	StartedAt  string   `json:"started_at,omitempty"`
	FinishedAt string   `json:"finished_at,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Devices    []Device `json:"devices"`
	Interfaces []Iface  `json:"interfaces"`
	Errors     []string `json:"errors,omitempty"`
	Stats      Stats    `json:"stats"`
}

type Options struct {
	Duration    time.Duration
	IfaceFilter string // comma-separated interface names, empty = all eligible
	PrivateOnly bool
	AutoAlias   bool
	Debug       bool
	Targets     []string // test/debug explicit host:port destinations
}

type Scanner struct {
	opts Options

	mu          sync.RWMutex
	commandMu   sync.Mutex
	devices     map[string]*Device
	ifaces      []Iface
	errors      []string
	scanning    bool
	startedAt   time.Time
	finishedAt  time.Time
	runDuration time.Duration
	tx          atomic.Uint64
	rx          atomic.Uint64
	parsed      atomic.Uint64
	ignored     atomic.Uint64
}

func NewScanner(opts Options) *Scanner {
	if opts.Duration <= 0 {
		opts.Duration = 6 * time.Second
	}
	return &Scanner{opts: opts, devices: map[string]*Device{}}
}

func (s *Scanner) Start() error {
	return s.StartWithDuration(s.opts.Duration)
}

func (s *Scanner) StartWithDuration(d time.Duration) error {
	if d < time.Second {
		d = time.Second
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		return ErrBusy
	}
	s.scanning = true
	s.runDuration = d
	s.startedAt = time.Now()
	s.finishedAt = time.Time{}
	s.errors = nil
	s.mu.Unlock()
	go s.run()
	return nil
}

func (s *Scanner) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	devs := make([]Device, 0, len(s.devices))
	for _, d := range s.devices {
		devs = append(devs, *d)
	}
	sort.Slice(devs, func(i, j int) bool {
		if devs[i].IP != devs[j].IP {
			return ipLess(devs[i].IP, devs[j].IP)
		}
		return devs[i].MAC < devs[j].MAC
	})
	var dur int64
	if !s.startedAt.IsZero() {
		end := s.finishedAt
		if end.IsZero() {
			end = time.Now()
		}
		dur = end.Sub(s.startedAt).Milliseconds()
	}
	out := Snapshot{
		Scanning:   s.scanning,
		DurationMS: dur,
		Devices:    devs,
		Interfaces: append([]Iface(nil), s.ifaces...),
		Errors:     append([]string(nil), s.errors...),
		Stats: Stats{
			Tx: s.tx.Load(), Rx: s.rx.Load(),
			Parsed: s.parsed.Load(), Ignored: s.ignored.Load(),
		},
	}
	if !s.startedAt.IsZero() {
		out.StartedAt = s.startedAt.Format(time.RFC3339)
	}
	if !s.finishedAt.IsZero() {
		out.FinishedAt = s.finishedAt.Format(time.RFC3339)
	}
	return out
}

func (s *Scanner) run() {
	s.mu.RLock()
	duration := s.runDuration
	s.mu.RUnlock()
	if duration <= 0 {
		duration = s.opts.Duration
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), duration+3*time.Second)
	defer cancel()

	addedAliases, aliasErrs := addHikvisionAliases(s.opts)
	defer removeAliases(addedAliases)

	endpoints, ifaces, errs := s.openEndpoints(ctx)
	s.mu.Lock()
	s.ifaces = ifaces
	s.errors = append(s.errors, aliasErrs...)
	s.errors = append(s.errors, errs...)
	s.mu.Unlock()

	if len(endpoints) == 0 {
		s.finish()
		return
	}
	defer closeEndpoints(endpoints)

	uuid := NewUUID()
	packet := InquiryPacket(uuid)

	var wg sync.WaitGroup
	for _, ep := range endpoints {
		wg.Add(1)
		go func(ep *endpoint) {
			defer wg.Done()
			s.receive(ep, start.Add(duration+750*time.Millisecond), uuid)
		}(ep)
	}

	dests := buildDestinations(endpoints, s.opts.Targets)
	for {
		if time.Since(start) >= duration {
			break
		}
		for _, d := range dests {
			if _, err := d.ep.conn.WriteToUDP(packet, d.addr); err != nil {
				continue
			}
			s.tx.Add(1)
		}
		remaining := duration - time.Since(start)
		if remaining <= 0 {
			break
		}
		wait := 1200 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	// Let replies arrive for the remaining scan window.
	if remaining := duration - time.Since(start); remaining > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(remaining):
		}
	}
	// Closing sockets unblocks readers at or before their deadline.
	closeEndpoints(endpoints)
	wg.Wait()
	s.finish()
}

func (s *Scanner) finish() {
	s.mu.Lock()
	s.scanning = false
	s.finishedAt = time.Now()
	s.mu.Unlock()
}

func (s *Scanner) receive(ep *endpoint, deadline time.Time, uuid string) {
	_ = ep.conn.SetReadDeadline(deadline)
	buf := make([]byte, 65535)
	for {
		n, src, err := ep.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if isSelfQuery(buf[:n], uuid) {
			continue
		}
		s.rx.Add(1)
		dev, ok := ParseResponse(buf[:n], src.IP)
		if !ok {
			if s.opts.Debug {
				if c := s.ignored.Add(1); c <= 16 {
					log.Printf("ignored %s %d bytes: %q", src, n, truncateBytes(buf[:n], 160))
				}
			} else {
				s.ignored.Add(1)
			}
			continue
		}
		s.parsed.Add(1)
		s.merge(dev, ep.iface, ep.ip, src.IP)
	}
}

func (s *Scanner) merge(dev *Device, via string, localIP, src net.IP) {
	now := time.Now().Format(time.RFC3339)
	key := dev.MAC
	if key == "" {
		key = dev.Serial
	}
	if key == "" {
		key = dev.IP
	}
	if key == "" && src != nil {
		key = src.String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.devices[key]; ok {
		fillEmpty(&old.IP, dev.IP)
		fillEmpty(&old.IPv6, dev.IPv6)
		fillEmpty(&old.Serial, dev.Serial)
		fillEmpty(&old.Model, dev.Model)
		fillEmpty(&old.DeviceType, dev.DeviceType)
		fillEmpty(&old.Firmware, dev.Firmware)
		fillEmpty(&old.DSPVersion, dev.DSPVersion)
		fillEmpty(&old.BootTime, dev.BootTime)
		fillEmpty(&old.Activated, dev.Activated)
		fillEmpty(&old.DHCP, dev.DHCP)
		fillEmpty(&old.CommandPort, dev.CommandPort)
		fillEmpty(&old.HTTPPort, dev.HTTPPort)
		fillEmpty(&old.SDKOverTLSPort, dev.SDKOverTLSPort)
		fillEmpty(&old.IPv4Gateway, dev.IPv4Gateway)
		fillEmpty(&old.IPv4Mask, dev.IPv4Mask)
		fillEmpty(&old.IPv6Gateway, dev.IPv6Gateway)
		fillEmpty(&old.AnalogChannels, dev.AnalogChannels)
		fillEmpty(&old.DigitalChannels, dev.DigitalChannels)
		fillEmpty(&old.OEMInfo, dev.OEMInfo)
		old.LastSeen = now
		appendUnique(&old.SeenVia, via)
		if localIP != nil {
			appendUnique(&old.SeenFrom, localIP.String())
		}
		if old.Raw == nil {
			old.Raw = dev.Raw
		} else {
			for k, v := range dev.Raw {
				if old.Raw[k] == "" {
					old.Raw[k] = v
				}
			}
		}
		return
	}
	dev.FirstSeen = now
	dev.LastSeen = now
	appendUnique(&dev.SeenVia, via)
	if localIP != nil {
		appendUnique(&dev.SeenFrom, localIP.String())
	}
	s.devices[key] = dev
}

func fillEmpty(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

func appendUnique(xs *[]string, v string) {
	if v == "" {
		return
	}
	for _, x := range *xs {
		if x == v {
			return
		}
	}
	*xs = append(*xs, v)
}

type endpoint struct {
	conn  *net.UDPConn
	iface string
	ip    net.IP
	bcast net.IP
}

type destination struct {
	ep   *endpoint
	addr *net.UDPAddr
	what string
}

func (s *Scanner) openEndpoints(ctx context.Context) ([]*endpoint, []Iface, []string) {
	if len(s.opts.Targets) > 0 {
		ep, err := openUDP(ctx, nil, "target")
		if err != nil {
			return nil, nil, []string{"open test socket: " + err.Error()}
		}
		return []*endpoint{ep}, nil, nil
	}

	var eps []*endpoint
	var ifaces []Iface
	var errs []string
	for _, ni := range candidateInterfaces(s.opts.PrivateOnly, s.opts.IfaceFilter) {
		ifaces = append(ifaces, ni)
		ep, err := openUDP(ctx, net.ParseIP(ni.IP), ni.Name)
		if err == nil {
			if b := net.ParseIP(ni.Broadcast); b != nil {
				ep.bcast = b
			}
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s (%s): %v", ni.Name, ni.IP, err))
			continue
		}
		eps = append(eps, ep)
	}
	if len(eps) == 0 && len(errs) == 0 {
		errs = append(errs, "no eligible IPv4 LAN interfaces")
	}
	return eps, ifaces, errs
}

func openUDP(ctx context.Context, ip net.IP, iface string) (*endpoint, error) {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	addr := "0.0.0.0:0"
	if ip != nil {
		addr = net.JoinHostPort(ip.String(), "37020")
	}
	pc, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil && ip != nil {
		// Another SADP daemon may own 37020. An ephemeral port still receives
		// unicast replies because devices answer the source address.
		pc, err = lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	}
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, errors.New("unexpected packet connection type")
	}
	_ = conn.SetReadBuffer(1 << 20)
	_ = conn.SetWriteBuffer(1 << 20)
	if ip4 := ip.To4(); ip4 != nil {
		configureSocket(conn, ip4, iface)
	}
	return &endpoint{conn: conn, iface: iface, ip: ip, bcast: broadcastFor(ip)}, nil
}

func configureSocket(conn *net.UDPConn, ip4 net.IP, iface string) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var a [4]byte
	copy(a[:], ip4)
	idx := 0
	if iface != "" {
		if ni, err := net.InterfaceByName(iface); err == nil {
			idx = ni.Index
		}
	}
	_ = raw.Control(func(fd uintptr) {
		f := int(fd)
		_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
		// A router can have the same IPv4 address on several interfaces (for
		// example br0 and a remote-access SSTP peer).  IP_MULTICAST_IF by
		// address then picks the wrong interface and probes never reach the
		// LAN.  Use the interface index and bind the socket to the device.
		if idx > 0 {
			_ = syscall.SetsockoptString(f, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			_ = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, &syscall.IPMreqn{Ifindex: int32(idx)})
			mreq := &syscall.IPMreqn{Multiaddr: [4]byte{239, 255, 255, 250}, Ifindex: int32(idx)}
			_ = syscall.SetsockoptIPMreqn(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
		} else {
			_ = syscall.SetsockoptInet4Addr(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, a)
			mreq := &syscall.IPMreq{Multiaddr: [4]byte{239, 255, 255, 250}, Interface: a}
			_ = syscall.SetsockoptIPMreq(f, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
		}
		_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
		_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0)
	})
}

func buildDestinations(eps []*endpoint, targets []string) []destination {
	var out []destination
	if len(targets) > 0 {
		for _, ep := range eps {
			for _, t := range targets {
				addr, err := net.ResolveUDPAddr("udp4", t)
				if err == nil {
					out = append(out, destination{ep: ep, addr: addr, what: "target"})
				}
			}
		}
		return out
	}
	seenGlobal := false
	for _, ep := range eps {
		if ep.ip == nil {
			continue
		}
		mcast := &net.UDPAddr{IP: net.ParseIP(MulticastAddress), Port: DefaultPort}
		out = append(out, destination{ep: ep, addr: mcast, what: "multicast"})
		if ep.bcast != nil {
			out = append(out, destination{ep: ep, addr: &net.UDPAddr{IP: ep.bcast, Port: DefaultPort}, what: "broadcast"})
		}
		if !seenGlobal {
			out = append(out, destination{ep: ep, addr: &net.UDPAddr{IP: net.IPv4bcast, Port: DefaultPort}, what: "broadcast-global"})
			seenGlobal = true
		}
	}
	return out
}

func closeEndpoints(eps []*endpoint) {
	for _, ep := range eps {
		_ = ep.conn.Close()
	}
}

func candidateInterfaces(privateOnly bool, filter string) []Iface {
	var want map[string]bool
	if strings.TrimSpace(filter) != "" {
		want = map[string]bool{}
		for _, n := range strings.Split(filter, ",") {
			if n = strings.TrimSpace(n); n != "" {
				want[n] = true
			}
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []Iface
	seenIP := map[string]bool{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if want != nil && !want[ifc.Name] {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			if seenIP[ip4.String()] {
				continue
			}
			priv := isPrivateOrHikvision(ip4)
			if privateOnly && !priv {
				continue
			}
			seenIP[ip4.String()] = true
			bcast := ""
			if b := directedBroadcast(ipnet); b != nil {
				bcast = b.String()
			}
			out = append(out, Iface{
				Name:      ifc.Name,
				IP:        ip4.String(),
				Broadcast: bcast,
				Private:   priv,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return ipLess(out[i].IP, out[j].IP)
	})
	return out
}

type alias struct {
	iface string
	cidr  string
}

const hikvisionFallbackCIDR = "192.0.0.1/24"

// addHikvisionAliases temporarily gives a private LAN interface an address in
// Hikvision's factory-reset subnet (192.0.0.1/24).  Without a source address in
// that subnet a reset device at 192.0.0.64 cannot route its SADP reply back.
// Only aliases that we added are returned and later removed.
func addHikvisionAliases(opts Options) ([]alias, []string) {
	if !opts.AutoAlias {
		return nil, nil
	}
	ifaces := candidateInterfaces(false, opts.IfaceFilter)
	var out []alias
	var errs []string
	seen := map[string]bool{}
	for _, ni := range ifaces {
		if !ni.Private || seen[ni.Name] {
			continue
		}
		seen[ni.Name] = true
		if hasHikvisionAddress(ifaces, ni.Name) {
			continue
		}
		if err := runIP("addr", "add", hikvisionFallbackCIDR, "dev", ni.Name); err != nil {
			errs = append(errs, fmt.Sprintf("auto-alias %s: %v", ni.Name, err))
			continue
		}
		out = append(out, alias{iface: ni.Name, cidr: hikvisionFallbackCIDR})
	}
	if len(out) > 0 {
		log.Printf("auto-alias: added %s on %s for this scan", hikvisionFallbackCIDR, strings.Join(aliasIfaces(out), ", "))
	}
	return out, errs
}

func hasHikvisionAddress(ifaces []Iface, name string) bool {
	for _, ni := range ifaces {
		if ni.Name != name {
			continue
		}
		ip4 := net.ParseIP(ni.IP).To4()
		if ip4 != nil && ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 {
			return true
		}
	}
	return false
}

func aliasIfaces(xs []alias) []string {
	out := make([]string, 0, len(xs))
	for _, a := range xs {
		out = append(out, a.iface)
	}
	return out
}

func removeAliases(xs []alias) {
	for _, a := range xs {
		if err := runIP("addr", "del", a.cidr, "dev", a.iface); err != nil {
			log.Printf("auto-alias cleanup %s: %v", a.iface, err)
		}
	}
	if len(xs) > 0 {
		log.Printf("auto-alias: removed %s from %s", hikvisionFallbackCIDR, strings.Join(aliasIfaces(xs), ", "))
	}
}

func runIP(args ...string) error {
	cmd := exec.Command("ip", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%v: %s", err, msg)
		}
		return err
	}
	return nil
}

func isPrivateOrHikvision(ip4 net.IP) bool {
	if ip4.IsPrivate() {
		return true
	}
	// Hikvision devices fall back to 192.0.0.64/24 after a factory reset.
	// That range is not RFC1918, but it is a local discovery segment.
	return len(ip4) == net.IPv4len && ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0
}

func broadcastFor(ip net.IP) net.IP {
	return net.IPv4bcast
}

func directedBroadcast(n *net.IPNet) net.IP {
	if n == nil {
		return nil
	}
	ip4 := n.IP.To4()
	if ip4 == nil || len(n.Mask) != net.IPv4len {
		return nil
	}
	b := make(net.IP, net.IPv4len)
	for i := 0; i < net.IPv4len; i++ {
		b[i] = ip4[i] | ^n.Mask[i]
	}
	if b.Equal(ip4) {
		return nil
	}
	return b
}

func ipLess(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia == nil || ib == nil {
		return a < b
	}
	return bytesCompare(ia.To4(), ib.To4()) < 0
}

func bytesCompare(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return len(a) - len(b)
}

func isSelfQuery(payload []byte, uuid string) bool {
	if !bytesContains(payload, "<Types>inquiry</Types>") ||
		bytesContains(payload, "<IPv4Address>") || bytesContains(payload, "<MAC>") {
		return false
	}
	return bytesContains(payload, "<Uuid>"+uuid+"</Uuid>")
}

func bytesContains(b []byte, s string) bool {
	return strings.Contains(string(b), s)
}

func truncateBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}
