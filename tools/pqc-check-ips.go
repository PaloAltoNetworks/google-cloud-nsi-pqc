package main

// IPS signature test (PAN-OS ThreatVault 93487-93506 "Use of Post Quantum Cyphers ... detected").
//
// Verified in the lab: the signatures fire when the server SELECTS a legacy OQS (NIST round 3)
// code point in its ServerHello - offering the code point in the ClientHello is not enough.
// Public OQS test servers only accept the modern 0xFE.. code points, which the signatures do
// not cover. So the test needs a cooperating server:
//
//   --ips-test-server <port>   tiny "experimental PQC C2" simulator: answers every ClientHello
//                              with a ServerHello that selects the client's key_share group
//   --ips-signature-test <url> sends one small ClientHello per legacy code point (one key_share
//                              each, single TCP packet) and reports what came back
//
// Only cleartext handshake messages are exchanged; no key material is ever used.

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Legacy OQS-OpenSSL 1.1.1 (NIST round 3) code points that map to a ThreatVault signature.
var ipsTests = []struct {
	group uint16
	name  string
	sig   string
}{
	{0x0200, "frodo640aes", "93488 Use of Post Quantum Cyphers FrodoKEM detected"},
	{0x2F80, "x25519_frodo640aes", "93496 Use of hybrid Classical and Post Quantum Cyphers ECDH and FrodoKEM detected"},
	{0x022C, "hqc128", "93489 Use of Post Quantum Cyphers HQC detected"},
	{0x2F3A, "p256_kyber512", "93490 Use of hybrid Classical and Post Quantum Cyphers ECDH and Crystals-Kyber detected"},
}

const ipsKeyShareLen = 64 // small share: the whole ClientHello fits in one TCP packet

// buildClientHello returns a TLS 1.3 ClientHello record offering exactly one group,
// with one key_share entry for that group.
func buildClientHello(host string, group uint16, shareLen int) []byte {
	var ch []byte
	ch = append(ch, 0x03, 0x03)
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	ch = append(ch, random...)
	sessID := make([]byte, 32)
	_, _ = rand.Read(sessID)
	ch = append(ch, 32)
	ch = append(ch, sessID...)
	ch = append(ch, 0x00, 0x04, 0x13, 0x02, 0x13, 0x01) // TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256
	ch = append(ch, 0x01, 0x00)                         // compression: null

	var exts []byte
	addExt := func(t uint16, data []byte) {
		h := make([]byte, 4)
		binary.BigEndian.PutUint16(h[0:2], t)
		binary.BigEndian.PutUint16(h[2:4], uint16(len(data)))
		exts = append(exts, h...)
		exts = append(exts, data...)
	}
	if host != "" && net.ParseIP(host) == nil {
		sni := make([]byte, 5+len(host))
		binary.BigEndian.PutUint16(sni[0:2], uint16(3+len(host)))
		binary.BigEndian.PutUint16(sni[3:5], uint16(len(host)))
		copy(sni[5:], host)
		addExt(0x0000, sni)
	}
	addExt(0x002b, []byte{0x02, 0x03, 0x04})                                           // supported_versions: TLS 1.3
	addExt(0x000d, []byte{0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05}) // signature_algorithms
	addExt(0x000a, []byte{0x00, 0x02, byte(group >> 8), byte(group)})                  // supported_groups
	share := make([]byte, shareLen)
	_, _ = rand.Read(share)
	ks := make([]byte, 6+shareLen)
	binary.BigEndian.PutUint16(ks[0:2], uint16(4+shareLen))
	binary.BigEndian.PutUint16(ks[2:4], group)
	binary.BigEndian.PutUint16(ks[4:6], uint16(shareLen))
	copy(ks[6:], share)
	addExt(0x0033, ks) // key_share

	el := make([]byte, 2)
	binary.BigEndian.PutUint16(el, uint16(len(exts)))
	ch = append(ch, el...)
	ch = append(ch, exts...)

	hs := append([]byte{0x01, byte(len(ch) >> 16), byte(len(ch) >> 8), byte(len(ch))}, ch...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// serverHelloGroup extracts the key_share group selected in a ServerHello handshake body.
func serverHelloGroup(body []byte) (uint16, bool) {
	// type(1) len(3) version(2) random(32) sid_len(1) sid cipher(2) comp(1) ext_len(2) exts
	if len(body) < 4+2+32+1 || body[0] != 0x02 {
		return 0, false
	}
	o := 4 + 2 + 32
	o += 1 + int(body[o])
	o += 3
	if o+2 > len(body) {
		return 0, false
	}
	end := o + 2 + int(binary.BigEndian.Uint16(body[o:o+2]))
	o += 2
	for o+4 <= len(body) && o+4 <= end {
		t := binary.BigEndian.Uint16(body[o : o+2])
		l := int(binary.BigEndian.Uint16(body[o+2 : o+4]))
		if t == 0x0033 && l >= 2 && o+6 <= len(body) {
			return binary.BigEndian.Uint16(body[o+4 : o+6]), true
		}
		o += 4 + l
	}
	return 0, false
}

func runIPSSignatureTest(target string) {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		fmt.Printf("Invalid URL: %v\n", err)
		os.Exit(1)
	}
	port := u.Port()
	if port == "" {
		port = "8443"
	}
	addr := net.JoinHostPort(u.Hostname(), port)

	fmt.Printf("Mode               : IPS SIGNATURE TEST (legacy OQS code points, one key_share per connection)\n")
	fmt.Printf("Target             : %s (%s)\n", target, addr)
	fmt.Printf("Note               : the target must run 'pqc-check --ips-test-server %s'\n\n", port)

	// The C2 simulator always answers with a ServerHello and never sends a TLS alert. So:
	// - reset / close before any answer  -> IPS action (e.g. Vulnerability Protection reset-both)
	// - no answer at all (read timeout)  -> the firewall decrypted the session and never completed
	//                                       the experimental PQC handshake (decryption policy)
	// - TLS alert                        -> handshake refused by the firewall decryption policy
	negotiated, reset, dropped := 0, 0, 0
	for i, t := range ipsTests {
		if i > 0 {
			time.Sleep(2 * time.Second)
		}
		fmt.Printf("[%d/%d] %-19s (0x%04x) -> ", i+1, len(ipsTests), t.name, t.group)
		conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			fmt.Printf("TCP CONNECT FAILED (%v)\n", err)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err = conn.Write(buildClientHello(u.Hostname(), t.group, ipsKeyShareLen)); err != nil {
			fmt.Printf("BLOCKED / WRITE FAILED (%v)\n", err)
			conn.Close()
			reset++
			continue
		}
		hdr := make([]byte, 5)
		if _, err = io.ReadFull(conn, hdr); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				fmt.Printf("BLOCKED / NO SERVER HELLO (handshake not completed by the firewall decryption policy)\n")
				dropped++
			} else {
				fmt.Printf("BLOCKED / RESET BY FIREWALL (%v)\n", err)
				reset++
			}
			conn.Close()
			continue
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
		_, _ = io.ReadFull(conn, body)
		conn.Close()
		switch {
		case hdr[0] == 0x16:
			if g, ok := serverHelloGroup(body); ok {
				fmt.Printf("NEGOTIATED 0x%04x  => expected IPS signature: %s\n", g, t.sig)
				negotiated++
			} else {
				fmt.Printf("SERVER HELLO WITHOUT key_share\n")
			}
		case hdr[0] == 0x15 && len(body) >= 2:
			fmt.Printf("BLOCKED BY TLS ALERT (level %d, code %d %s) - handshake refused by the firewall decryption policy\n",
				body[0], body[1], alertName(body[1]))
			dropped++
		default:
			fmt.Printf("UNEXPECTED RECORD 0x%02x\n", hdr[0])
		}
	}

	n := len(ipsTests)
	fmt.Printf("\nResult             : %d negotiated, %d blocked (of %d)\n", negotiated, reset+dropped, n)
	switch {
	case negotiated > 0:
		fmt.Printf("Interpretation     : experimental PQC was negotiated in cleartext - check Monitor > Logs > Threat for the signatures above\n")
	case dropped == n:
		fmt.Printf("Interpretation     : the firewall decrypted the sessions and did not let any experimental PQC handshake complete - check Monitor > Logs > Decryption\n")
	case reset == n:
		fmt.Printf("Interpretation     : all experimental PQC handshakes were reset (e.g. Vulnerability Protection action reset-both) - check Monitor > Logs > Threat\n")
	case reset+dropped == n:
		fmt.Printf("Interpretation     : all experimental PQC handshakes were blocked by the firewall - check Monitor > Logs > Decryption and Threat\n")
	}
}

func alertName(code byte) string {
	switch code {
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	}
	return "alert"
}

// runIPSTestServer simulates an attacker's C2 endpoint that accepts experimental PQC: it answers
// every ClientHello with a ServerHello selecting the client's key_share group, then closes.
func runIPSTestServer(port string) {
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Printf("Cannot listen on :%s (%v)\n", port, err)
		os.Exit(1)
	}
	fmt.Printf("Mode               : IPS TEST SERVER (experimental PQC C2 simulator)\n")
	fmt.Printf("Listening          : 0.0.0.0:%s - answers every ClientHello by selecting the client's key_share group\n", port)
	fmt.Printf("Stop               : Ctrl+C\n\n")
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go serveOne(c)
	}
}

func serveOne(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x16 {
		return
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	if _, err := io.ReadFull(c, body); err != nil || len(body) < 4+2+32+1 || body[0] != 0x01 {
		return
	}
	// ClientHello: session id, cipher suites, compression, extensions -> key_share group
	o := 4 + 2 + 32
	sidLen := int(body[o])
	if o+1+sidLen+2 > len(body) {
		return
	}
	sid := body[o+1 : o+1+sidLen]
	o += 1 + sidLen
	o += 2 + int(binary.BigEndian.Uint16(body[o:o+2])) // cipher suites
	if o+1 > len(body) {
		return
	}
	o += 1 + int(body[o]) // compression methods
	if o+2 > len(body) {
		return
	}
	end := o + 2 + int(binary.BigEndian.Uint16(body[o:o+2]))
	o += 2
	var group uint16
	found := false
	for o+4 <= end && o+4 <= len(body) {
		t := binary.BigEndian.Uint16(body[o : o+2])
		l := int(binary.BigEndian.Uint16(body[o+2 : o+4]))
		if t == 0x0033 && l >= 6 && o+8 <= len(body) {
			group = binary.BigEndian.Uint16(body[o+6 : o+8]) // first key_share entry
			found = true
		}
		o += 4 + l
	}
	if !found {
		return
	}

	share := make([]byte, ipsKeyShareLen)
	_, _ = rand.Read(share)
	exts := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04} // supported_versions: TLS 1.3
	ks := make([]byte, 8+len(share))
	binary.BigEndian.PutUint16(ks[0:2], 0x0033)
	binary.BigEndian.PutUint16(ks[2:4], uint16(4+len(share)))
	binary.BigEndian.PutUint16(ks[4:6], group)
	binary.BigEndian.PutUint16(ks[6:8], uint16(len(share)))
	copy(ks[8:], share)
	exts = append(exts, ks...)

	sh := []byte{0x03, 0x03}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	sh = append(sh, random...)
	sh = append(sh, byte(len(sid)))
	sh = append(sh, sid...)
	sh = append(sh, 0x13, 0x02, 0x00) // TLS_AES_256_GCM_SHA384, no compression
	sh = append(sh, byte(len(exts)>>8), byte(len(exts)))
	sh = append(sh, exts...)
	hs := append([]byte{0x02, byte(len(sh) >> 16), byte(len(sh) >> 8), byte(len(sh))}, sh...)
	rec := append([]byte{0x16, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	rec = append(rec, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01) // ChangeCipherSpec (middlebox compatibility)
	_, _ = c.Write(rec)

	name := "experimental PQC"
	switch group {
	case 0x11EC:
		// The firewall decrypted the session and opened its own server-side leg with NIST ML-KEM.
		name = "X25519MLKEM768 - firewall server-side leg"
	case 0x001D, 0x0017:
		name = "classical"
	}
	for _, t := range ipsTests {
		if t.group == group {
			name = t.name
		}
	}
	fmt.Printf("%s  %-21s ClientHello key_share 0x%04x -> ServerHello selected 0x%04x (%s)\n",
		time.Now().Format("15:04:05"), c.RemoteAddr(), group, group, name)
	time.Sleep(500 * time.Millisecond)
}
