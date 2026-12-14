package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Exact live OQS / PAN-OS Experimental PQC code points:
// - Modern OQS / test.openquantumsafe.org (0xFE13..0xFE33)
// - Legacy OQS code points tracked by PAN-OS ThreatVault IPS signatures (Content 8692+: 0x0200..0x0246, 0x2F00..0x2F87, 0x6399)
const (
	// Live test.openquantumsafe.org code points
	GroupBIKEL3          uint16 = 0xFE13 // bikel3 (port 6007)
	GroupP384BIKEL3      uint16 = 0xFE14 // p384_bikel3 (port 6027)
	GroupFrodo640AES     uint16 = 0xFE23 // frodo640aes (port 6017)
	GroupP256Frodo640AES uint16 = 0xFE24 // p256_frodo640aes (port 6042)
	GroupX25519Frodo640  uint16 = 0xFE25 // x25519_frodo640aes (port 6043)
	GroupHQC1            uint16 = 0xFE33 // hqc1 (port 6021)

	// PAN-OS ThreatVault IPS signature code points (Content 8692+)
	SigFrodo640AES       uint16 = 0x0200 // frodo640aes
	SigP256Frodo640AES   uint16 = 0x2F00 // p256_frodo640aes
	SigX25519Frodo640AES uint16 = 0x2F80 // x25519_frodo640aes
	SigFrodo640SHAKE     uint16 = 0x0201 // frodo640shake
	SigP256Frodo640SHAKE uint16 = 0x2F01 // p256_frodo640shake
	SigBIKEL1            uint16 = 0x023A // bikel1
	SigP256BIKEL1        uint16 = 0x2F3A // p256_bikel1
	SigBIKEL3            uint16 = 0x023B // bikel3
	SigP384BIKEL3        uint16 = 0x2F3B // p384_bikel3
	SigHQC128            uint16 = 0x0244 // hqc128
	SigP256HQC128        uint16 = 0x2F44 // p256_hqc128
	SigKyber512          uint16 = 0x023C // kyber512
	SigP256Kyber512      uint16 = 0x2F3C // p256_kyber512
	SigKyber768          uint16 = 0x023D // kyber768
	SigP384Kyber768      uint16 = 0x2F3D // p384_kyber768
	SigX25519Kyber768D0  uint16 = 0x6399 // x25519_kyber768_draft00
)

var groupNames = map[uint16]string{
	0x11EC: "X25519MLKEM768",
	0xFE13: "bikel3",
	0xFE14: "p384_bikel3",
	0xFE23: "frodo640aes",
	0xFE24: "p256_frodo640aes",
	0xFE25: "x25519_frodo640aes",
	0xFE33: "hqc1",
	0x0200: "frodo640aes(IPS)",
	0x023A: "bikel1(IPS)",
	0x0244: "hqc128(IPS)",
	0x6399: "x25519_kyber768(IPS)",
}

var groupKeyLen = map[string]struct {
	id     uint16
	keyLen int
}{
	"6007": {GroupBIKEL3, 3110},
	"6027": {GroupP384BIKEL3, 97 + 3110},
	"6017": {GroupFrodo640AES, 9616},
	"6042": {GroupP256Frodo640AES, 65 + 9616},
	"6043": {GroupX25519Frodo640, 32 + 9616},
	"6021": {GroupHQC1, 2249},
}

func sendExperimentalClientHello(targetURL string) {
	if !strings.Contains(targetURL, "://") {
		targetURL = "https://" + targetURL
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Hostname() == "" {
		fmt.Printf("Invalid URL: %v\n", err)
		os.Exit(1)
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	// Default to a compact key_share (e.g. bikel1 / kyber draft 32-byte or small share) so the entire ClientHello
	// fits in a SINGLE TCP packet (< 1460 bytes MTU) unless connecting to a specific 9KB FrodoKEM port!
	// Fitting in 1 TCP packet ensures PAN-OS IPS signatures trigger immediately on the first packet.
	ksGroup := SigX25519Frodo640AES
	ksLen := 64
	if info, ok := groupKeyLen[port]; ok {
		ksGroup = info.id
		ksLen = info.keyLen
	}

	fmt.Printf("Mode               : EXPERIMENTAL OPEN-SOURCE PQC ONLY (FrodoKEM / BIKE / HQC - no classical or ML-KEM fallback)\n")
	fmt.Printf("Target             : %s (%s)\n", targetURL, addr)
	fmt.Printf("Offered Groups     : FrodoKEM, BIKE, HQC (both live OQS 0xfe13..0xfe33 and PAN-OS IPS 0x0200..0x2f80 code points)\n")

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		fmt.Printf("Result             : TCP CONNECT FAILED (%v)\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var ch []byte
	ch = append(ch, 0x03, 0x03)
	randomBytes := make([]byte, 32)
	_, _ = rand.Read(randomBytes)
	ch = append(ch, randomBytes...)
	sessID := make([]byte, 32)
	_, _ = rand.Read(sessID)
	ch = append(ch, 32)
	ch = append(ch, sessID...)
	ch = append(ch, 0x00, 0x04, 0x13, 0x02, 0x13, 0x01)
	ch = append(ch, 0x01, 0x00)

	var exts []byte
	addExt := func(extType uint16, data []byte) {
		b := make([]byte, 4)
		binary.BigEndian.PutUint16(b[0:2], extType)
		binary.BigEndian.PutUint16(b[2:4], uint16(len(data)))
		exts = append(exts, b...)
		exts = append(exts, data...)
	}

	if net.ParseIP(host) == nil {
		sni := make([]byte, 5+len(host))
		binary.BigEndian.PutUint16(sni[0:2], uint16(3+len(host)))
		sni[2] = 0x00
		binary.BigEndian.PutUint16(sni[3:5], uint16(len(host)))
		copy(sni[5:], []byte(host))
		addExt(0x0000, sni)
	}

	addExt(0x002b, []byte{0x02, 0x03, 0x04})

	addExt(0x000d, []byte{
		0x00, 0x08,
		0x04, 0x03,
		0x05, 0x03,
		0x08, 0x04,
		0x08, 0x05,
	})

	// Include BOTH live OQS experimental IDs AND PAN-OS ThreatVault IPS signature IDs
	expGroups := []uint16{
		ksGroup,
		GroupBIKEL3,
		GroupP384BIKEL3,
		GroupFrodo640AES,
		GroupP256Frodo640AES,
		GroupX25519Frodo640,
		GroupHQC1,
		SigFrodo640AES,
		SigP256Frodo640AES,
		SigX25519Frodo640AES,
		SigFrodo640SHAKE,
		SigP256Frodo640SHAKE,
		SigBIKEL1,
		SigP256BIKEL1,
		SigBIKEL3,
		SigP384BIKEL3,
		SigHQC128,
		SigP256HQC128,
		SigKyber512,
		SigP256Kyber512,
		SigKyber768,
		SigP384Kyber768,
		SigX25519Kyber768D0,
	}
	sgData := make([]byte, 2+len(expGroups)*2)
	binary.BigEndian.PutUint16(sgData[0:2], uint16(len(expGroups)*2))
	for i, g := range expGroups {
		binary.BigEndian.PutUint16(sgData[2+i*2:4+i*2], g)
	}
	addExt(0x000a, sgData)

	// Send key_share entries for both live OQS group and IPS signature group
	pubKey := make([]byte, ksLen)
	_, _ = rand.Read(pubKey)
	if ksGroup == GroupP256Frodo640AES || ksGroup == GroupP384BIKEL3 {
		pubKey[0] = 0x04
	}
	ksEntry := make([]byte, 2+4+len(pubKey))
	binary.BigEndian.PutUint16(ksEntry[0:2], uint16(4+len(pubKey)))
	binary.BigEndian.PutUint16(ksEntry[2:4], ksGroup)
	binary.BigEndian.PutUint16(ksEntry[4:6], uint16(len(pubKey)))
	copy(ksEntry[6:], pubKey)
	addExt(0x0033, ksEntry)

	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	ch = append(ch, extLen...)
	ch = append(ch, exts...)

	hs := make([]byte, 4+len(ch))
	hs[0] = 0x01
	hs[1] = byte(len(ch) >> 16)
	hs[2] = byte(len(ch) >> 8)
	hs[3] = byte(len(ch))
	copy(hs[4:], ch)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)

	_, err = conn.Write(rec)
	if err != nil {
		fmt.Printf("Result             : BLOCKED / WRITE FAILED (%v)\n", err)
		os.Exit(1)
	}

	respHdr := make([]byte, 5)
	_, err = io.ReadFull(conn, respHdr)
	if err != nil {
		fmt.Printf("Result             : BLOCKED / DROPPED BY FIREWALL\n")
		fmt.Printf("Details            : Connection closed/reset before ServerHello (%v)\n", err)
		os.Exit(1)
	}

	recType := respHdr[0]
	recLen := binary.BigEndian.Uint16(respHdr[3:5])
	respBody := make([]byte, recLen)
	_, _ = io.ReadFull(conn, respBody)

	if recType == 0x15 && len(respBody) >= 2 {
		fmt.Printf("Result             : BLOCKED BY TLS ALERT\n")
		fmt.Printf("TLS Alert          : Level=%d, AlertCode=%d (0x%02x - handshake_failure)\n", respBody[0], respBody[1], respBody[1])
		os.Exit(1)
	}

	if recType == 0x16 && len(respBody) > 0 && respBody[0] == 0x02 {
		var selectedGroup uint16
		for i := 0; i+6 <= len(respBody); i++ {
			if respBody[i] == 0x00 && respBody[i+1] == 0x33 {
				if i+8 <= len(respBody) {
					selectedGroup = binary.BigEndian.Uint16(respBody[i+4 : i+6])
				}
				break
			}
		}
		gName := groupNames[selectedGroup]
		if gName == "" {
			gName = "Experimental-PQC"
		}
		fmt.Printf("Result             : CONNECTED (Server accepted Experimental PQC handshake!)\n")
		fmt.Printf("TLS Version        : TLS 1.3\n")
		fmt.Printf("Negotiated Group   : %s (0x%04x)\n", gName, selectedGroup)
		fmt.Printf("Experimental PQC   : true\n")
		return
	}

	fmt.Printf("Result             : SERVER RESPONDED (Record Type 0x%02x, Length %d)\n", recType, recLen)
}

func main() {
	strictPQC := flag.Bool("strict-pqc-only", false, "Force ONLY NIST PQC-Standard groups (ML-KEM) with no classical fallback")
	expPQC := flag.Bool("experimental-pqc-only", false, "Force ONLY Experimental open-source PQC groups (FrodoKEM/BIKE/HQC) with no classical or ML-KEM fallback")
	ipsTest := flag.Bool("ips-signature-test", false, "Send legacy OQS PQC code points (FrodoKEM/HQC/Kyber) to an --ips-test-server target to trigger PAN-OS IPS signatures 93487-93506")
	ipsServer := flag.String("ips-test-server", "", "Run an experimental PQC C2 simulator on this TCP port (target for --ips-signature-test)")
	flag.Parse()

	if *ipsServer != "" {
		runIPSTestServer(*ipsServer)
		return
	}

	args := flag.Args()
	if len(args) < 1 {
		fmt.Println("Usage: pqc-check [--strict-pqc-only | --experimental-pqc-only | --ips-signature-test] <https://target-ip-or-domain[:port]>")
		fmt.Println("       pqc-check --ips-test-server <port>")
		os.Exit(1)
	}
	target := args[0]

	if *ipsTest {
		runIPSSignatureTest(target)
		return
	}

	if *expPQC {
		sendExperimentalClientHello(target)
		return
	}

	var curves []tls.CurveID
	modeDesc := "Normal Hybrid (PQC-Standard preferred + Classical fallback)"

	if *strictPQC {
		curves = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
		}
		modeDesc = "STRICT PQC-STANDARD ONLY (ML-KEM only - no classical fallback)"
	} else {
		curves = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		}
	}

	fmt.Printf("Mode               : %s\n", modeDesc)
	fmt.Printf("Target             : %s\n", target)

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}

	resp, err := client.Get(target)
	if err != nil {
		fmt.Printf("Result             : BLOCKED / FAILED\n")
		fmt.Printf("Error Details      : %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	state := resp.TLS
	if state == nil {
		fmt.Println("No TLS state found.")
		os.Exit(1)
	}

	isPQC := state.CurveID == tls.X25519MLKEM768 ||
		state.CurveID == tls.SecP256r1MLKEM768 ||
		state.CurveID == tls.SecP384r1MLKEM1024

	fmt.Printf("Result             : CONNECTED\n")
	fmt.Printf("HTTP Status        : %s\n", resp.Status)
	fmt.Printf("TLS Version        : %s\n", tls.VersionName(state.Version))
	fmt.Printf("Cipher Suite       : %s\n", tls.CipherSuiteName(state.CipherSuite))
	fmt.Printf("Key Exchange Group : %s (0x%04x)\n", state.CurveID.String(), uint16(state.CurveID))
	fmt.Printf("PQC Active         : %v\n", isPQC)
}
