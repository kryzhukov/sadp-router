package sadp

import (
	"net"
	"testing"
	"time"
)

func TestScanTarget(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))

	reply := []byte(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>x</Uuid><Types>inquiry</Types>` +
		`<DeviceType>389</DeviceType><DeviceDescription>DS-7608NI-K2</DeviceDescription>` +
		`<DeviceSN>DS-7608NI-K2/8P0123456789</DeviceSN><MAC>44:19:B6:AA:BB:CC</MAC>` +
		`<IPv4Address>192.168.10.64</IPv4Address><SoftwareVersion>V4.30.000</SoftwareVersion>` +
		`<Activated>true</Activated><HttpPort>80</HttpPort><CommandPort>8000</CommandPort></Probe>`)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for i := 0; i < 2; i++ {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == 0 {
				return
			}
			_, _ = srv.WriteToUDP(reply, addr)
		}
	}()

	sc := NewScanner(Options{Targets: []string{srv.LocalAddr().String()}, Duration: 1200 * time.Millisecond})
	if err := sc.StartWithDuration(1200 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		snap := sc.Snapshot()
		if !snap.Scanning && snap.Stats.Tx > 0 {
			if len(snap.Devices) != 1 {
				t.Fatalf("devices = %d, stats=%+v errors=%v", len(snap.Devices), snap.Stats, snap.Errors)
			}
			d := snap.Devices[0]
			if d.MAC != "44:19:B6:AA:BB:CC" || d.Model != "DS-7608NI-K2" || d.IP != "192.168.10.64" {
				t.Fatalf("unexpected device: %+v", d)
			}
			if snap.Stats.Rx < 1 || snap.Stats.Parsed < 1 {
				t.Fatalf("bad stats: %+v", snap.Stats)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v", snap)
		}
		time.Sleep(40 * time.Millisecond)
	}
}

func TestScanBusy(t *testing.T) {
	// A target that never answers keeps the first scan alive long enough to
	// observe the guard deterministically.
	a, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer a.Close()
	sc := NewScanner(Options{Targets: []string{a.LocalAddr().String()}})
	if err := sc.StartWithDuration(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := sc.StartWithDuration(2 * time.Second); err != ErrBusy {
		t.Fatalf("second start = %v, want ErrBusy", err)
	}
	if err := sc.StartWithDuration(2 * time.Second); err != nil && err != ErrBusy {
		t.Fatalf("unexpected: %v", err)
	}
	if !sc.Snapshot().Scanning {
		t.Fatal("scan should still be running")
	}
}

func TestHikvisionDefaultRangeIsScannable(t *testing.T) {
	for _, s := range []string{"192.0.0.1", "192.0.0.64", "192.168.1.1", "10.1.2.3"} {
		if !isPrivateOrHikvision(net.ParseIP(s).To4()) {
			t.Fatalf("%s should be eligible", s)
		}
	}
	if isPrivateOrHikvision(net.ParseIP("8.8.8.8").To4()) {
		t.Fatal("public address should not be eligible")
	}
}
