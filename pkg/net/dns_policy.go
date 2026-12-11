package net

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
)

const (
	dnsHeaderSize      = 12
	dnsMinUDPSize      = 512
	dnsPacketBufSize   = 4096
	dnsUpstreamTimeout = 5 * time.Second

	dnsTypeA     uint16 = 1
	dnsTypeNS    uint16 = 2
	dnsTypeCNAME uint16 = 5
	dnsTypeSOA   uint16 = 6
	dnsTypePTR   uint16 = 12
	dnsTypeMX    uint16 = 15
	dnsTypeTXT   uint16 = 16
	dnsTypeAAAA  uint16 = 28
	dnsTypeSRV   uint16 = 33
	dnsTypeHTTPS uint16 = 65
	dnsTypeANY   uint16 = 255

	dnsRcodeFormErr  byte = 1
	dnsRcodeNXDomain byte = 3
)

var errMalformedDNS = errors.New("malformed DNS packet")

// hasInvalidWireQName checks the wire-format QNAME starting at byte 12 for
// malformed compression pointers (into header, self-referential, or forward),
// embedded literal dots inside a single label, or non-printable/non-ASCII bytes.
func hasInvalidWireQName(pkt []byte) bool {
	if len(pkt) < dnsHeaderSize+1 {
		return true
	}
	offset := dnsHeaderSize
	const maxJumps = 16
	jumps := 0

	for {
		if offset >= len(pkt) {
			return true
		}
		b := pkt[offset]
		if b == 0 {
			return false
		}
		if b&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return true
			}
			jumps++
			if jumps > maxJumps {
				return true
			}
			ptr := int(binary.BigEndian.Uint16(pkt[offset:offset+2]) & 0x3FFF)
			// In Question 1, valid backward pointers cannot reference the 12-byte
			// header or jump to/past the current offset.
			if ptr < dnsHeaderSize || ptr >= offset {
				return true
			}
			offset = ptr
			continue
		}
		if b&0xC0 != 0 {
			return true
		}
		labelLen := int(b)
		offset++
		if offset+labelLen > len(pkt) {
			return true
		}
		for _, ch := range pkt[offset : offset+labelLen] {
			if ch == '.' || ch <= 0x20 || ch >= 0x7f {
				return true
			}
		}
		offset += labelLen
	}
}

func isAllowedDNSQueryType(qtype uint16) bool {
	return qtype == dnsTypeA || qtype == dnsTypeAAAA
}

func dnsQueryTypeName(qtype uint16) string {
	switch qtype {
	case dnsTypeA:
		return "A"
	case dnsTypeNS:
		return "NS"
	case dnsTypeCNAME:
		return "CNAME"
	case dnsTypeSOA:
		return "SOA"
	case dnsTypePTR:
		return "PTR"
	case dnsTypeMX:
		return "MX"
	case dnsTypeTXT:
		return "TXT"
	case dnsTypeAAAA:
		return "AAAA"
	case dnsTypeSRV:
		return "SRV"
	case dnsTypeHTTPS:
		return "HTTPS"
	case dnsTypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func buildDNSErrorMessage(id uint16, recursionDesired bool, question *dnsmessage.Question, rcode dnsmessage.RCode) []byte {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 id,
			Response:           true,
			RecursionDesired:   recursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
	}
	if question != nil {
		msg.Questions = []dnsmessage.Question{*question}
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil
	}
	return packed
}

// evaluateDNSQuery parses, validates, and canonicalizes a guest DNS query
// against the policy engine, emitting a structured DNS audit event for every
// packet (including malformed queries even when no allowlist is active).
//
// Only standard single-question queries (QR=0, OPCODE=0, QDCOUNT=1, ANCOUNT=0,
// NSCOUNT=0, optional clean EDNS0 OPT) are accepted. Allowed queries are
// re-serialized from scratch so raw guest bytes and covert trailing/EDNS data
// are never forwarded upstream.
func evaluateDNSQuery(query []byte, pol *policy.Engine, events chan<- api.Event) (upstreamQuery []byte, blockedResp []byte, allow bool) {
	if len(query) < dnsHeaderSize {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, nil, false
	}

	txID := binary.BigEndian.Uint16(query[0:2])
	rd := (query[2] & 0x01) != 0

	var parser dnsmessage.Parser
	hdr, err := parser.Start(query)
	if err != nil {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, buildDNSErrorMessage(txID, rd, nil, dnsmessage.RCodeFormatError), false
	}

	// Never reply to or forward packets with QR=1 (prevents reflection loops).
	if hdr.Response {
		emitDNSEvent(events, "", "UNKNOWN", true, "unexpected DNS response packet")
		return nil, nil, false
	}

	if hdr.OpCode != 0 {
		emitDNSEvent(events, "", "UNKNOWN", true, "unsupported DNS opcode")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}

	if hasInvalidWireQName(query) {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}

	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}

	if _, err := parser.AnswerHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}
	if _, err := parser.AuthorityHeader(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}

	var optUDPSize uint16
	seenOPT := false
	for {
		ah, addErr := parser.AdditionalHeader()
		if errors.Is(addErr, dnsmessage.ErrSectionDone) {
			break
		}
		if addErr != nil || ah.Type != dnsmessage.TypeOPT || seenOPT || ah.Name.String() != "." {
			emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
			return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
		}
		if _, optErr := parser.OPTResource(); optErr != nil {
			emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
			return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
		}
		seenOPT = true
		size := uint16(ah.Class)
		if size < dnsMinUDPSize {
			size = dnsMinUDPSize
		}
		if size > dnsPacketBufSize {
			size = dnsPacketBufSize
		}
		optUDPSize = size
	}

	q := questions[0]
	qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	fqdn := "."
	if qname != "" {
		fqdn = qname + "."
	}
	cleanName, err := dnsmessage.NewName(fqdn)
	if err != nil {
		emitDNSEvent(events, "", "UNKNOWN", true, "malformed DNS query")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}

	cleanQuestion := dnsmessage.Question{
		Name:  cleanName,
		Type:  q.Type,
		Class: q.Class,
	}
	qtypeName := dnsQueryTypeName(uint16(q.Type))
	enforcing := pol != nil && pol.HasAllowedHosts()

	if enforcing {
		if q.Class != dnsmessage.ClassINET {
			emitDNSEvent(events, qname, qtypeName, true, "DNS query class not allowed")
			return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, &cleanQuestion, dnsmessage.RCodeNameError), false
		}
		if !isAllowedDNSQueryType(uint16(q.Type)) {
			emitDNSEvent(events, qname, qtypeName, true, "DNS query type not allowed")
			return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, &cleanQuestion, dnsmessage.RCodeNameError), false
		}
		if qname == "" || !pol.IsHostPatternAllowed(qname) {
			emitDNSEvent(events, qname, qtypeName, true, "host not in allowlist")
			return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, &cleanQuestion, dnsmessage.RCodeNameError), false
		}
	}

	cleanMsg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               hdr.ID,
			RecursionDesired: hdr.RecursionDesired,
		},
		Questions: []dnsmessage.Question{cleanQuestion},
	}
	if optUDPSize > 0 {
		cleanMsg.Additionals = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("."),
				Type:  dnsmessage.TypeOPT,
				Class: dnsmessage.Class(optUDPSize),
			},
			Body: &dnsmessage.OPTResource{},
		}}
	}
	packed, err := cleanMsg.Pack()
	if err != nil {
		emitDNSEvent(events, qname, qtypeName, true, "malformed DNS query")
		return nil, buildDNSErrorMessage(hdr.ID, hdr.RecursionDesired, nil, dnsmessage.RCodeFormatError), false
	}

	emitDNSEvent(events, qname, qtypeName, false, "")
	return packed, nil, true
}

// handleTCPDNSConn processes RFC 1035 2-byte length-prefixed DNS-over-TCP
// queries on port 53 through evaluateDNSQuery and relays allowed canonical
// queries exclusively to the configured upstream dnsServers.
func handleTCPDNSConn(guestConn net.Conn, dnsServers []string, pol *policy.Engine, events chan<- api.Event) {
	defer guestConn.Close()

	for {
		_ = guestConn.SetReadDeadline(time.Now().Add(dnsUpstreamTimeout))
		var lenBuf [2]byte
		if _, err := io.ReadFull(guestConn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > dnsPacketBufSize {
			emitDNSEvent(events, "", "UNKNOWN", true, "malformed TCP DNS query")
			return
		}

		query := make([]byte, msgLen)
		if _, err := io.ReadFull(guestConn, query); err != nil {
			emitDNSEvent(events, "", "UNKNOWN", true, "malformed TCP DNS query")
			return
		}

		upstreamQuery, blockedResp, allowed := evaluateDNSQuery(query, pol, events)
		if !allowed {
			if len(blockedResp) > 0 {
				_ = writeTCPDNSFrame(guestConn, blockedResp, dnsUpstreamTimeout)
			}
			if len(blockedResp) <= dnsHeaderSize {
				return
			}
			continue
		}

		if len(dnsServers) == 0 {
			return
		}

		relayed := false
		for _, server := range dnsServers {
			resp, err := exchangeTCPDNS(upstreamQuery, server, dnsUpstreamTimeout)
			if err != nil {
				continue
			}
			if writeTCPDNSFrame(guestConn, resp, dnsUpstreamTimeout) != nil {
				return
			}
			relayed = true
			break
		}
		if !relayed {
			return
		}
	}
}

func exchangeTCPDNS(query []byte, server string, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", dnsServerAddr(server), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if err := writeTCPDNSFrame(conn, query, timeout); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 {
		return nil, errMalformedDNS
	}

	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func writeTCPDNSFrame(conn net.Conn, payload []byte, timeout time.Duration) error {
	if len(payload) == 0 || len(payload) > 0xFFFF {
		return errMalformedDNS
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := conn.Write(frame)
	return err
}

func dnsServerAddr(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(server, "53")
}

func emitDNSEvent(events chan<- api.Event, qname, qtype string, blocked bool, reason string) {
	if events == nil {
		return
	}
	select {
	case events <- api.Event{
		Type:      "dns",
		Timestamp: time.Now().Unix(),
		DNS: &api.DNSEvent{
			Query:       qname,
			QueryType:   qtype,
			Blocked:     blocked,
			BlockReason: reason,
		},
	}:
	default:
	}
}
