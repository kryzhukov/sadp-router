package sadp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"net"
	"strconv"
	"strings"
)

const (
	MulticastAddress = "239.255.255.250"
	DefaultPort      = 37020
)

// NewUUID returns the 36-character uppercase GUID form emitted by SADP.
// The Windows client uses UuidCreate and formats the result as
// %08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand is available on Linux; this is a defensive fallback.
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	h := strings.ToUpper(hex.EncodeToString(b[:]))
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// InquiryPacket builds the multicast/broadcast discovery datagram. The SADP
// client sends this XML as the complete UDP payload (sendto receives the XML
// buffer and its strlen directly; there is no binary prefix).
func InquiryPacket(uuid string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>` + uuid + `</Uuid><Types>inquiry</Types></Probe>`)
}

// Device is a normalized SADP inquiry response. Raw holds every flat XML
// element observed, so firmware-specific fields remain available to the UI.
type Device struct {
	MAC             string            `json:"mac"`
	UUID            string            `json:"uuid,omitempty"`
	IP              string            `json:"ip"`
	IPv6            string            `json:"ipv6,omitempty"`
	Serial          string            `json:"serial,omitempty"`
	Model           string            `json:"model,omitempty"`
	DeviceType      string            `json:"device_type,omitempty"`
	Firmware        string            `json:"firmware,omitempty"`
	DSPVersion      string            `json:"dsp_version,omitempty"`
	BootTime        string            `json:"boot_time,omitempty"`
	Activated       string            `json:"activated,omitempty"`
	DHCP            string            `json:"dhcp,omitempty"`
	CommandPort     string            `json:"command_port,omitempty"`
	HTTPPort        string            `json:"http_port,omitempty"`
	SDKOverTLSPort  string            `json:"sdk_over_tls_port,omitempty"`
	IPv4Gateway     string            `json:"ipv4_gateway,omitempty"`
	IPv4Mask        string            `json:"ipv4_mask,omitempty"`
	Salt            string            `json:"salt,omitempty"`
	Salt2           string            `json:"salt2,omitempty"`
	IPv6Gateway     string            `json:"ipv6_gateway,omitempty"`
	AnalogChannels  string            `json:"analog_channels,omitempty"`
	DigitalChannels string            `json:"digital_channels,omitempty"`
	OEMInfo         string            `json:"oem_info,omitempty"`
	SeenVia         []string          `json:"seen_via,omitempty"`
	SeenFrom        []string          `json:"seen_from,omitempty"`
	FirstSeen       string            `json:"first_seen"`
	LastSeen        string            `json:"last_seen"`
	Raw             map[string]string `json:"raw,omitempty"`
}

// ParseFields returns the flat XML fields of a SADP Probe/ProbeMatch reply.
// It is shared by inquiry parsing and by command replies, which use the same
// envelope but different result elements.
func ParseFields(payload []byte) (map[string]string, bool) {
	fields, _, ok := parseProbeFields(payload)
	return fields, ok
}

func parseProbeFields(payload []byte) (map[string]string, string, bool) {
	payload = bytes.TrimSpace(bytes.Trim(payload, "\x00"))
	if len(payload) == 0 {
		return nil, "", false
	}
	root := ""
	if i := bytes.Index(payload, []byte("<ProbeMatch")); i >= 0 {
		payload, root = payload[i:], "ProbeMatch"
	} else if i := bytes.Index(payload, []byte("<Probe")); i >= 0 {
		payload, root = payload[i:], "Probe"
	}
	if root == "" {
		return nil, "", false
	}
	if i := bytes.LastIndexByte(payload, '>'); i >= 0 {
		payload = payload[:i+1]
	}
	dec := xml.NewDecoder(bytes.NewReader(payload))
	fields := map[string]string{}
	inProbe := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == root {
				inProbe = true
				continue
			}
			if !inProbe {
				continue
			}
			var value string
			if err := dec.DecodeElement(&value, &t); err != nil {
				continue
			}
			value = strings.TrimSpace(value)
			if value != "" {
				fields[t.Name.Local] = value
			}
		case xml.EndElement:
			if t.Name.Local == root && inProbe {
				inProbe = false
			}
		}
	}
	if len(fields) == 0 {
		return nil, "", false
	}
	return fields, root, true
}

// ParseResponse accepts an XML inquiry response, optionally preceded by bytes
// from a legacy SADP packet, and returns a normalized device. It only accepts
// Probe-shaped payloads; arbitrary XML is not treated as a device.
func ParseResponse(payload []byte, src net.IP) (*Device, bool) {
	fields, _, ok := parseProbeFields(payload)
	if !ok {
		return nil, false
	}
	ip := get(fields, "IPv4Address", "IPAddress", "IP")
	if ip == "" && src != nil {
		ip = src.String()
	}
	mac := normalizeMAC(get(fields, "MAC", "Mac", "MACAddress"))
	if mac == "" && ip == "" {
		return nil, false
	}
	// Avoid treating an unrelated XML document that merely contains a Probe
	// element as a device.
	if get(fields, "Types") != "" && !strings.EqualFold(get(fields, "Types"), "inquiry") {
		return nil, false
	}
	d := &Device{
		MAC:             mac,
		UUID:            get(fields, "Uuid", "UUID"),
		IP:              ip,
		IPv6:            get(fields, "IPv6Address"),
		Serial:          get(fields, "SerialNO", "DeviceSN", "SerialNumber"),
		Model:           get(fields, "DeviceDescription", "Model", "DeviceModel"),
		DeviceType:      get(fields, "DeviceType"),
		Firmware:        get(fields, "SoftwareVersion", "FirmwareVersion"),
		DSPVersion:      get(fields, "DSPVersion"),
		BootTime:        get(fields, "BootTime"),
		Activated:       get(fields, "Activated"),
		DHCP:            get(fields, "DHCP", "DHCPAbility"),
		CommandPort:     get(fields, "CommandPort"),
		HTTPPort:        get(fields, "HttpPort", "HTTPPort"),
		SDKOverTLSPort:  get(fields, "SDKOverTLSPort"),
		IPv4Gateway:     get(fields, "IPv4Gateway"),
		IPv4Mask:        get(fields, "IPv4SubnetMask"),
		Salt:            get(fields, "Salt"),
		Salt2:           get(fields, "Salt2"),
		IPv6Gateway:     get(fields, "IPv6Gateway"),
		AnalogChannels:  get(fields, "AnalogChannelNum"),
		DigitalChannels: get(fields, "DigitalChannelNum"),
		OEMInfo:         get(fields, "OEMInfo"),
		Raw:             fields,
	}
	return d, true
}

func get(fields map[string]string, names ...string) string {
	for _, name := range names {
		if v, ok := fields[name]; ok && v != "" {
			return v
		}
	}
	for k, v := range fields {
		for _, name := range names {
			if strings.EqualFold(k, name) && v != "" {
				return v
			}
		}
	}
	return ""
}

func normalizeMAC(s string) string {
	repl := strings.NewReplacer(":", "", "-", "", ".", "", " ", "", "\t", "")
	h := strings.ToUpper(repl.Replace(strings.TrimSpace(s)))
	if len(h) != 12 {
		return strings.TrimSpace(s)
	}
	if _, err := strconv.ParseUint(h, 16, 64); err != nil {
		return strings.TrimSpace(s)
	}
	return h[0:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:12]
}
