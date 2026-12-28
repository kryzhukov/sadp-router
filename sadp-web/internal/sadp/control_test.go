package sadp

import (
	"strings"
	"testing"
)

func TestBuildUpdateSalted(t *testing.T) {
	packet := string(buildUpdate("UUID-1", "AA:BB:CC:DD:EE:FF", "cipher", true, UpdateRequest{
		IP: "192.168.1.10", Mask: "255.255.255.0", Gateway: "192.168.1.1", DHCP: true,
		CommandPort: 8000, HTTPPort: 80,
	}))
	for _, want := range []string{"<Types>update</Types>", `<Password bSalt="true">cipher</Password>`, "<DHCP>true</DHCP>", "<IPv4Address>192.168.1.10</IPv4Address>", "<HttpPort>80</HttpPort>"} {
		if !strings.Contains(packet, want) {
			t.Fatalf("missing %q in %s", want, packet)
		}
	}
}

func TestBuildAnswerReset(t *testing.T) {
	packet := string(buildAnswerReset("UUID-1", "AA:BB:CC:DD:EE:FF", []QuestionAnswer{
		{ID: 16, Answer: "a1"}, {ID: 17, Answer: "a2"}, {ID: 18, Answer: "a3"},
	}, "cipher"))
	if !strings.Contains(packet, "<Types>AnswerReset</Types>") || !strings.Contains(packet, "<Password>cipher</Password>") {
		t.Fatalf("packet = %s", packet)
	}
	if strings.Count(packet, "<Question>") != 3 || strings.Count(packet, "<mark>true</mark>") != 3 {
		t.Fatalf("question count = %s", packet)
	}
}

func TestUpdateRequestValidation(t *testing.T) {
	bad := UpdateRequest{IP: "not-an-ip", Mask: "255.255.255.0", CommandPort: 8000}
	if bad.validate() == nil {
		t.Fatal("invalid IPv4 accepted")
	}
	good := UpdateRequest{IP: "192.168.1.10", Mask: "255.255.255.0", Gateway: "192.168.1.1", CommandPort: 8000}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestBuildResetByCodeWithPassword(t *testing.T) {
	plain := string(buildResetByCode("UUID-1", "AA:BB:CC:DD:EE:FF", "RESET-CODE", ""))
	if !strings.Contains(plain, "<Types>reset</Types>") || !strings.Contains(plain, "<Code>RESET-CODE</Code>") || strings.Contains(plain, "<Password>") {
		t.Fatalf("plain reset = %s", plain)
	}
	withPW := string(buildResetByCode("UUID-1", "AA:BB:CC:DD:EE:FF", "RESET-CODE", "cipher"))
	if !strings.Contains(withPW, "<Code>RESET-CODE</Code>") || !strings.Contains(withPW, "<Password>cipher</Password>") {
		t.Fatalf("reset with password = %s", withPW)
	}
}

func TestNormalizeUpdatePreservesCurrentDevice(t *testing.T) {
	dev := Device{
		CommandPort: "8000", HTTPPort: "80", SDKOverTLSPort: "8443",
		IPv4Mask: "255.255.255.0", IPv4Gateway: "192.168.3.1",
		IPv6: "fe80::1", IPv6Gateway: "::", Raw: map[string]string{"IPv6MaskLen": "64"},
	}
	got := normalizeUpdate(dev, UpdateRequest{IP: "192.168.3.75", Mask: "255.255.255.0"})
	if got.Gateway != dev.IPv4Gateway || got.CommandPort != 8000 || got.HTTPPort != 80 || got.SDKOverTLSPort != 8443 {
		t.Fatalf("normalized = %+v", got)
	}
	if got.IPv6 != dev.IPv6 || got.IPv6Gateway != dev.IPv6Gateway || got.IPv6MaskLen != 64 {
		t.Fatalf("ipv6 = %q %q %d", got.IPv6, got.IPv6Gateway, got.IPv6MaskLen)
	}
	packet := string(buildUpdate("U", "AA:BB:CC:DD:EE:FF", "pw", false, got))
	for _, want := range []string{"<IPv6Address>fe80::1</IPv6Address>", "<CommandPort>8000</CommandPort>", "<HttpPort>80</HttpPort>", "<SDKOverTLSPort>8443</SDKOverTLSPort>"} {
		if !strings.Contains(packet, want) {
			t.Fatalf("missing %q in %s", want, packet)
		}
	}
}
