package sadp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupported is returned for operations whose wire format is not
// implemented or verified for the selected firmware.
var ErrUnsupported = errors.New("operation is not supported for this device")

type CommandReply struct {
	Type   string            `json:"type,omitempty"`
	UUID   string            `json:"uuid,omitempty"`
	Status string            `json:"status,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
	Raw    string            `json:"raw,omitempty"`
}

func (r *CommandReply) OK() bool {
	return strings.EqualFold(r.Status, "success")
}

// Execute sends one SADP command and waits for the reply matching uuid. It
// deliberately serializes commands because every command needs UDP 37020 and
// because a scan and a write must not race on the same socket.
func (s *Scanner) Execute(ctx context.Context, dev Device, packet []byte, uuid string, timeout time.Duration) (*CommandReply, error) {
	s.commandMu.Lock()
	defer s.commandMu.Unlock()

	s.mu.RLock()
	scanning := s.scanning
	s.mu.RUnlock()
	if scanning {
		return nil, ErrBusy
	}
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	cleanupAlias := s.ensureCommandAlias(dev)
	defer cleanupAlias()
	ep, err := s.endpointFor(dev)
	if err != nil {
		return nil, err
	}
	defer ep.conn.Close()

	if s.opts.Debug {
		local := ep.conn.LocalAddr().String()
		log.Printf("command: send %d bytes from %s to %s (%s): %q", len(packet), local, dev.IP, dev.MAC, trimDebug(packet))
	}
	if _, err := ep.conn.WriteToUDP(packet, &net.UDPAddr{IP: net.ParseIP(dev.IP), Port: DefaultPort}); err != nil {
		return nil, fmt.Errorf("send to %s: %w", dev.IP, err)
	}
	// Some firmware only consumes commands received on the SADP multicast or
	// broadcast address, so mirror the original client instead of relying on
	// unicast alone.
	dests := []*net.UDPAddr{
		{IP: net.ParseIP(MulticastAddress), Port: DefaultPort},
		{IP: net.IPv4bcast, Port: DefaultPort},
	}
	if ep.bcast != nil {
		dests = append(dests, &net.UDPAddr{IP: ep.bcast, Port: DefaultPort})
	}
	for _, dst := range dests {
		_, _ = ep.conn.WriteToUDP(packet, dst)
	}

	deadline := time.Now().Add(timeout)
	_ = ep.conn.SetReadDeadline(deadline)
	buf := make([]byte, 65535)
	for {
		n, addr, err := ep.conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fmt.Errorf("device did not answer within %s", timeout)
			}
			return nil, err
		}
		fields, ok := ParseFields(buf[:n])
		if !ok {
			if s.opts.Debug {
				log.Printf("command: non-XML packet %d bytes from %s: %q", n, addr, trimDebug(buf[:n]))
			}
			continue
		}
		if s.opts.Debug {
			log.Printf("command: packet from %s type=%s uuid=%s mac=%s", addr, get(fields, "Types", "Type"), get(fields, "Uuid", "UUID"), get(fields, "MAC"))
		}
		gotUUID := get(fields, "Uuid", "UUID")
		gotMAC := get(fields, "MAC")
		// Some DVR firmware answers with a fresh UUID rather than echoing the
		// request. A matching device MAC is sufficient to attribute the reply.
		if gotUUID != "" && !strings.EqualFold(gotUUID, uuid) && !(gotMAC != "" && strings.EqualFold(gotMAC, dev.MAC)) {
			continue
		}
		return &CommandReply{
			Type:   get(fields, "Types", "Type"),
			UUID:   gotUUID,
			Status: get(fields, "Result", "Status", "State"),
			Fields: fields,
			Raw:    string(buf[:n]),
		}, nil
	}
}

func trimDebug(b []byte) string {
	if len(b) > 400 {
		b = b[:400]
	}
	return string(b)
}

func (s *Scanner) ensureCommandAlias(dev Device) func() {
	// The DVR family can bind its SADP replies to the address that sent the
	// inquiry. If the scan discovered it through the temporary 192.0.0.1
	// alias, keep that address for the command instead of falling back to br0.
	if !s.opts.AutoAlias || !containsString(dev.SeenFrom, "192.0.0.1") {
		return func() {}
	}
	added, _ := addHikvisionAliases(s.opts)
	return func() { removeAliases(added) }
}

func (s *Scanner) endpointFor(dev Device) (*endpoint, error) {
	// First choice: the exact local address that received the ProbeMatch.
	for _, ip := range dev.SeenFrom {
		if net.ParseIP(ip) == nil {
			continue
		}
		iface := ""
		if len(dev.SeenVia) > 0 {
			iface = dev.SeenVia[0]
		}
		ep, err := openUDP(context.Background(), net.ParseIP(ip), iface)
		if err == nil {
			return ep, nil
		}
	}
	// Prefer the interface that saw the device. This keeps the source address
	// on the same L2 segment as the target.
	ifaces := candidateInterfaces(s.opts.PrivateOnly, s.opts.IfaceFilter)
	var chosen *Iface
	for i := range ifaces {
		for _, seen := range dev.SeenVia {
			if ifaces[i].Name == seen && ipInSubnet(dev.IP, ifaces[i].IP, ifaces[i].Broadcast) {
				chosen = &ifaces[i]
				break
			}
		}
		if chosen != nil {
			break
		}
	}
	if chosen == nil {
		for i := range ifaces {
			if ipInSubnet(dev.IP, ifaces[i].IP, ifaces[i].Broadcast) {
				chosen = &ifaces[i]
				break
			}
		}
	}
	if chosen == nil && len(ifaces) > 0 {
		chosen = &ifaces[0]
	}
	if chosen == nil {
		return nil, errors.New("no eligible IPv4 interface for command")
	}
	ep, err := openUDP(context.Background(), net.ParseIP(chosen.IP), chosen.Name)
	if err != nil {
		return nil, err
	}
	if b := net.ParseIP(chosen.Broadcast); b != nil {
		ep.bcast = b
	}
	return ep, nil
}

func containsString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func ipInSubnet(ipStr, ifaceIP, bcast string) bool {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false
	}
	if bcast == "" {
		return true
	}
	b := net.ParseIP(bcast).To4()
	if b == nil {
		return true
	}
	// A directed broadcast lets us accept the whole /24-ish segment without
	// carrying a netmask through the API.
	return ip[0] == b[0] && ip[1] == b[1] && ip[2] == b[2]
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func buildExchangeCode(uuid, mac, publicKeyB64 string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><MAC>%s</MAC><Types>exchangecode</Types><Code>%s</Code></Probe>`,
		xmlEscape(uuid), xmlEscape(mac), xmlEscape(publicKeyB64)))
}

func buildActivate(uuid, mac, encryptedPassword string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><MAC>%s</MAC><Types>activate</Types><Password>%s</Password></Probe>`,
		xmlEscape(uuid), xmlEscape(mac), xmlEscape(encryptedPassword)))
}

func buildResetByCode(uuid, mac, code, encryptedPassword string) []byte {
	if encryptedPassword == "" {
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><MAC>%s</MAC><Types>reset</Types><Code>%s</Code></Probe>`,
			xmlEscape(uuid), xmlEscape(mac), xmlEscape(code)))
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><MAC>%s</MAC><Types>reset</Types><Code>%s</Code><Password>%s</Password></Probe>`,
		xmlEscape(uuid), xmlEscape(mac), xmlEscape(code), xmlEscape(encryptedPassword)))
}

type UpdateRequest struct {
	IP             string `json:"ip"`
	Mask           string `json:"mask"`
	Gateway        string `json:"gateway"`
	DHCP           bool   `json:"dhcp"`
	CommandPort    int    `json:"command_port"`
	HTTPPort       int    `json:"http_port"`
	SDKOverTLSPort int    `json:"sdk_over_tls_port"`
	IPv6           string `json:"ipv6"`
	IPv6Gateway    string `json:"ipv6_gateway"`
	IPv6MaskLen    int    `json:"ipv6_mask_len"`
}

func (r UpdateRequest) validate() error {
	if net.ParseIP(r.IP).To4() == nil {
		return fmt.Errorf("invalid IPv4 address %q", r.IP)
	}
	if net.ParseIP(r.Mask).To4() == nil {
		return fmt.Errorf("invalid IPv4 mask %q", r.Mask)
	}
	if r.Gateway != "" && net.ParseIP(r.Gateway).To4() == nil {
		return fmt.Errorf("invalid gateway %q", r.Gateway)
	}
	if r.IPv6 != "" && net.ParseIP(r.IPv6) == nil {
		return fmt.Errorf("invalid IPv6 address %q", r.IPv6)
	}
	if r.IPv6Gateway != "" && net.ParseIP(r.IPv6Gateway) == nil {
		return fmt.Errorf("invalid IPv6 gateway %q", r.IPv6Gateway)
	}
	if r.IPv6MaskLen < 0 || r.IPv6MaskLen > 128 {
		return errors.New("IPv6 mask length out of range")
	}
	if r.CommandPort < 0 || r.CommandPort > 65535 || r.HTTPPort < 0 || r.HTTPPort > 65535 || r.SDKOverTLSPort < 0 || r.SDKOverTLSPort > 65535 {
		return errors.New("port out of range")
	}
	return nil
}

func buildUpdate(uuid, mac, passwordValue string, salted bool, r UpdateRequest) []byte {
	attr := ""
	if salted {
		attr = ` bSalt="true"`
	}
	dhcp := "false"
	if r.DHCP {
		dhcp = "true"
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><Types>update</Types><PWErrorParse>true</PWErrorParse><MAC>%s</MAC><Password%s>%s</Password><IPv4Address>%s</IPv4Address><CommandPort>%d</CommandPort><IPv4SubnetMask>%s</IPv4SubnetMask><IPv4Gateway>%s</IPv4Gateway><IPv6Address>%s</IPv6Address><IPv6Gateway>%s</IPv6Gateway><IPv6MaskLen>%d</IPv6MaskLen><DHCP>%s</DHCP>`,
		xmlEscape(uuid), xmlEscape(mac), attr, xmlEscape(passwordValue), xmlEscape(r.IP), r.CommandPort, xmlEscape(r.Mask), xmlEscape(r.Gateway), xmlEscape(r.IPv6), xmlEscape(r.IPv6Gateway), r.IPv6MaskLen, dhcp)
	if r.HTTPPort != 0 {
		fmt.Fprintf(&b, `<HttpPort>%d</HttpPort>`, r.HTTPPort)
	}
	if r.SDKOverTLSPort != 0 {
		fmt.Fprintf(&b, `<SDKOverTLSPort>%d</SDKOverTLSPort>`, r.SDKOverTLSPort)
	}
	b.WriteString(`</Probe>`)
	return []byte(b.String())
}

func devicePassword(dev Device, username, password, uuid string) (string, bool, error) {
	return updatePassword(username, password, dev.Salt, dev.Salt2, uuid)
}

// normalizeUpdate fills omitted fields from the current device state.  A
// network update is a full replacement on Hikvision firmware: sending empty
// IPv6 values or zero ports can silently clear them even when the operator only
// wanted to change the IPv4 address.  UI and CLI callers may omit these fields,
// so preserve what the device reported.
func normalizeUpdate(dev Device, r UpdateRequest) UpdateRequest {
	if r.Gateway == "" {
		r.Gateway = dev.IPv4Gateway
	}
	if r.CommandPort == 0 {
		r.CommandPort = currentPort(dev.CommandPort, 8000)
	}
	if r.HTTPPort == 0 {
		r.HTTPPort = currentPort(dev.HTTPPort, 80)
	}
	if r.SDKOverTLSPort == 0 {
		r.SDKOverTLSPort = currentPort(dev.SDKOverTLSPort, 0)
	}
	if r.IPv6 == "" {
		r.IPv6 = dev.IPv6
	}
	if r.IPv6Gateway == "" {
		r.IPv6Gateway = dev.IPv6Gateway
	}
	if r.IPv6MaskLen == 0 && r.IPv6 != "" {
		r.IPv6MaskLen = currentPort(dev.Raw["IPv6MaskLen"], 64)
		if r.IPv6MaskLen > 128 {
			r.IPv6MaskLen = 64
		}
	}
	return r
}

func currentPort(value string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 1 || n > 65535 {
		return fallback
	}
	return n
}

func (s *Scanner) UpdateNetwork(ctx context.Context, dev Device, password string, r UpdateRequest) (*CommandReply, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	r = normalizeUpdate(dev, r)
	uuid := operationUUID(dev)
	value, salted, err := devicePassword(dev, "admin", password, uuid)
	if err != nil {
		return nil, err
	}
	return s.Execute(ctx, dev, buildUpdate(uuid, dev.MAC, value, salted, r), uuid, 18*time.Second)
}

func (s *Scanner) Activate(ctx context.Context, dev Device, password string) (*CommandReply, error) {
	if strings.EqualFold(dev.Activated, "true") {
		return nil, errors.New("device is already activated")
	}
	session, err := newActivationSession()
	if err != nil {
		return nil, err
	}
	exUUID := operationUUID(dev)
	ex, err := s.Execute(ctx, dev, buildExchangeCode(exUUID, dev.MAC, session.publicB64), exUUID, 18*time.Second)
	if err != nil {
		return nil, fmt.Errorf("exchangecode: %w", err)
	}
	if !ex.OK() {
		return ex, fmt.Errorf("exchangecode rejected: %s", ex.Status)
	}
	code := get(ex.Fields, "Code", "ExchangeCode")
	if code == "" {
		return ex, errors.New("exchangecode reply has no Code")
	}
	enc, err := session.password(code, password)
	if err != nil {
		return ex, err
	}
	uuid := operationUUID(dev)
	return s.Execute(ctx, dev, buildActivate(uuid, dev.MAC, enc), uuid, 18*time.Second)
}

func (s *Scanner) ResetByCode(ctx context.Context, dev Device, code, newPassword string) (*CommandReply, error) {
	if strings.TrimSpace(code) == "" {
		return nil, errors.New("reset code is empty")
	}
	encPassword := ""
	if newPassword != "" {
		session, err := newActivationSession()
		if err != nil {
			return nil, err
		}
		exUUID := operationUUID(dev)
		ex, err := s.Execute(ctx, dev, buildExchangeCode(exUUID, dev.MAC, session.publicB64), exUUID, 18*time.Second)
		if err != nil {
			return nil, fmt.Errorf("exchangecode: %w", err)
		}
		if !ex.OK() {
			return ex, fmt.Errorf("exchangecode rejected: %s", ex.Status)
		}
		resetCode := get(ex.Fields, "Code", "ExchangeCode")
		if resetCode == "" {
			return ex, errors.New("exchangecode reply has no Code")
		}
		random, err := session.random(resetCode)
		if err != nil {
			return ex, err
		}
		encPassword, err = encryptPasswordWithRandom(random, newPassword)
		if err != nil {
			return ex, err
		}
	}
	uuid := operationUUID(dev)
	return s.Execute(ctx, dev, buildResetByCode(uuid, dev.MAC, code, encPassword), uuid, 18*time.Second)
}

type QuestionAnswer struct {
	ID     int    `json:"id"`
	Answer string `json:"answer"`
}

func buildAnswerReset(uuid, mac string, questions []QuestionAnswer, encPassword string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><MAC>%s</MAC><Types>AnswerReset</Types><QuestionList>`,
		xmlEscape(uuid), xmlEscape(mac))
	for _, q := range questions {
		fmt.Fprintf(&b, `<Question><ID>%d</ID><Answer>%s</Answer><mark>true</mark></Question>`, q.ID, xmlEscape(q.Answer))
	}
	// The device only accepts three answered questions in the reset flow.
	fmt.Fprintf(&b, `</QuestionList><Password>%s</Password></Probe>`, xmlEscape(encPassword))
	return []byte(b.String())
}

func (s *Scanner) ResetByQuestions(ctx context.Context, dev Device, newPassword string, questions []QuestionAnswer) (*CommandReply, error) {
	if len(questions) != 3 {
		return nil, errors.New("exactly three security questions are required")
	}
	for _, q := range questions {
		if q.ID <= 0 || strings.TrimSpace(q.Answer) == "" {
			return nil, errors.New("each question needs a positive ID and an answer")
		}
	}
	session, err := newActivationSession()
	if err != nil {
		return nil, err
	}
	exUUID := operationUUID(dev)
	ex, err := s.Execute(ctx, dev, buildExchangeCode(exUUID, dev.MAC, session.publicB64), exUUID, 18*time.Second)
	if err != nil {
		return nil, fmt.Errorf("exchangecode: %w", err)
	}
	if !ex.OK() {
		return ex, fmt.Errorf("exchangecode rejected: %s", ex.Status)
	}
	code := get(ex.Fields, "Code", "ExchangeCode")
	if code == "" {
		return ex, errors.New("exchangecode reply has no Code")
	}
	random, err := session.random(code)
	if err != nil {
		return ex, err
	}
	encPassword, err := encryptPasswordWithRandom(random, newPassword)
	if err != nil {
		return ex, err
	}
	answers := make([]QuestionAnswer, 0, len(questions))
	for _, q := range questions {
		enc, err := encryptAnswerWithRandom(random, q.Answer)
		if err != nil {
			return ex, err
		}
		answers = append(answers, QuestionAnswer{ID: q.ID, Answer: enc})
	}
	uuid := operationUUID(dev)
	return s.Execute(ctx, dev, buildAnswerReset(uuid, dev.MAC, answers, encPassword), uuid, 18*time.Second)
}

// operationUUID uses the device UUID advertised in its ProbeMatch. Original SADP
// reuses that identity for commands; some older DVR firmware only answers then.
func operationUUID(dev Device) string {
	if strings.TrimSpace(dev.UUID) != "" {
		return dev.UUID
	}
	return NewUUID()
}

func buildLamp(uuid, mac string, on bool) []byte {
	action := "close"
	if on {
		action = "open"
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><Types>lamp</Types><MAC>%s</MAC><Action>%s</Action></Probe>`,
		xmlEscape(uuid), xmlEscape(mac), action))
}

// Lamp turns the device locate LED/beeper on or off. It needs no password and
// is the "identify this box" action from the original SADP UI.
func (s *Scanner) Lamp(ctx context.Context, dev Device, on bool) (*CommandReply, error) {
	uuid := operationUUID(dev)
	return s.Execute(ctx, dev, buildLamp(uuid, dev.MAC, on), uuid, 8*time.Second)
}
func (s *Scanner) SecurityQuestions(ctx context.Context, dev Device) (*CommandReply, error) {
	uuid := operationUUID(dev)
	packet := []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid><MAC>%s</MAC><Types>getsecurityquestion</Types></Probe>`, xmlEscape(uuid), xmlEscape(dev.MAC)))
	return s.Execute(ctx, dev, packet, uuid, 18*time.Second)
}
