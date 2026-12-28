package sadp

import (
	"net"
	"strings"
	"testing"
)

func TestUUIDShape(t *testing.T) {
	u := NewUUID()
	if len(u) != 36 || strings.Count(u, "-") != 4 {
		t.Fatalf("bad uuid %q", u)
	}
	if u[14] != '4' {
		t.Fatalf("expected v4 uuid, got %q", u)
	}
	if !strings.Contains(u, "-") {
		t.Fatal("dashes missing")
	}
}

func TestInquiryPacket(t *testing.T) {
	p := string(InquiryPacket("00112233-4455-6677-8899-AABBCCDDEEFF"))
	if !strings.HasPrefix(p, `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>`) {
		t.Fatalf("unexpected prefix: %q", p)
	}
	if !strings.Contains(p, "<Types>inquiry</Types>") {
		t.Fatalf("missing inquiry type: %q", p)
	}
	if strings.ContainsRune(p, 0) {
		t.Fatal("unexpected NUL")
	}
}

func TestParseResponse(t *testing.T) {
	payload := []byte("\x01\x02\x00<?xml version=\"1.0\" encoding=\"utf-8\"?><ProbeMatch>" +
		"<Uuid>00112233-4455-6677-8899-AABBCCDDEEFF</Uuid><Types>inquiry</Types>" +
		"<DeviceType>389</DeviceType><DeviceDescription>DS-7616NI-K2</DeviceDescription>" +
		"<DeviceSN>DS-7616NI-K2/16P0123456789</DeviceSN><MAC>44-19-b6-01-02-03</MAC>" +
		"<CommandPort>8000</CommandPort><HttpPort>80</HttpPort>" +
		"<IPv4Address>192.168.1.64</IPv4Address><IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>" +
		"<IPv4Gateway>192.168.1.1</IPv4Gateway><SoftwareVersion>V4.1.10</SoftwareVersion>" +
		"<DSPVersion>V5.0</DSPVersion><Activated>true</Activated><DHCP>false</DHCP>" +
		"<AnalogChannelNum>16</AnalogChannelNum><DigitalChannelNum>8</DigitalChannelNum>" +
		"</ProbeMatch>\x00")
	d, ok := ParseResponse(payload, net.ParseIP("192.168.1.64"))
	if !ok {
		t.Fatal("response not parsed")
	}
	if d.MAC != "44:19:B6:01:02:03" {
		t.Fatalf("mac = %q", d.MAC)
	}
	if d.Model != "DS-7616NI-K2" || d.Serial != "DS-7616NI-K2/16P0123456789" {
		t.Fatalf("model/serial = %q/%q", d.Model, d.Serial)
	}
	if d.AnalogChannels != "16" || d.DigitalChannels != "8" {
		t.Fatalf("channels = %q/%q", d.AnalogChannels, d.DigitalChannels)
	}
}

func TestParseResponseRejectsOtherXML(t *testing.T) {
	if _, ok := ParseResponse([]byte(`<Probe><Types>update</Types><MAC>AA:BB:CC:DD:EE:FF</MAC></Probe>`), nil); ok {
		t.Fatal("update response accepted as discovery result")
	}
	if _, ok := ParseResponse([]byte(`<html><body>hello</body></html>`), nil); ok {
		t.Fatal("non-SADP XML accepted")
	}
}

func TestSelfQuery(t *testing.T) {
	u := NewUUID()
	p := InquiryPacket(u)
	if !isSelfQuery(p, u) {
		t.Fatalf("self query not detected: %s", p)
	}
}
