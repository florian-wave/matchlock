package net

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeDNSQuery(id, qtype uint16, hostname string) []byte {
	return makeDNSQueryWithClass(id, qtype, 1, hostname)
}

func makeDNSQueryWithClass(id, qtype, qclass uint16, hostname string) []byte {
	q := make([]byte, 0, 64)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	hdr[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	q = append(q, hdr[:]...)
	for _, label := range strings.Split(strings.TrimSuffix(hostname, "."), ".") {
		if label == "" {
			continue
		}
		q = append(q, byte(len(label)))
		q = append(q, []byte(label)...)
	}
	q = append(q, 0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	q = append(q, tail[:]...)
	return q
}

func TestEvaluateDNSQuery_AllowsAllowlistedAAndAAAAAndReserializes(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.anthropic.com", "*.github.com"},
	})
	events := make(chan api.Event, 4)

	for _, tc := range []struct {
		name  string
		qtype uint16
		wantT string
	}{
		{"API.Anthropic.COM", dnsTypeA, "A"},
		{"objects.github.com", dnsTypeAAAA, "AAAA"},
	} {
		t.Run(tc.name+"_"+tc.wantT, func(t *testing.T) {
			upstreamQuery, resp, allow := evaluateDNSQuery(makeDNSQuery(0x1234, tc.qtype, tc.name), pol, events)
			assert.True(t, allow)
			assert.Nil(t, resp)
			require.NotEmpty(t, upstreamQuery)

			// Verify upstreamQuery is a clean canonical single-question packet with lowercased name.
			var p dnsmessage.Parser
			hdr, err := p.Start(upstreamQuery)
			require.NoError(t, err)
			assert.Equal(t, uint16(0x1234), hdr.ID)
			qs, err := p.AllQuestions()
			require.NoError(t, err)
			require.Len(t, qs, 1)
			assert.Equal(t, strings.ToLower(tc.name)+".", qs[0].Name.String())

			select {
			case ev := <-events:
				require.Equal(t, "dns", ev.Type)
				require.NotNil(t, ev.DNS)
				assert.Equal(t, strings.ToLower(tc.name), ev.DNS.Query)
				assert.Equal(t, tc.wantT, ev.DNS.QueryType)
				assert.False(t, ev.DNS.Blocked)
			case <-time.After(time.Second):
				t.Fatal("expected DNS event")
			}
		})
	}
}

func TestEvaluateDNSQuery_StripsCovertEDNSOptionsDuringReserialization(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.anthropic.com"},
	})
	events := make(chan api.Event, 4)

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x2222, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("api.anthropic.com."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("."),
				Type:  dnsmessage.TypeOPT,
				Class: dnsmessage.Class(1232),
			},
			Body: &dnsmessage.OPTResource{
				Options: []dnsmessage.Option{
					{Code: 65001, Data: []byte("COVERT-EXFIL-PAYLOAD")},
				},
			},
		}},
	}
	raw, err := msg.Pack()
	require.NoError(t, err)
	require.Contains(t, string(raw), "COVERT-EXFIL-PAYLOAD")

	upstreamQuery, blockedResp, allow := evaluateDNSQuery(raw, pol, events)
	require.True(t, allow)
	assert.Nil(t, blockedResp)
	assert.NotContains(t, string(upstreamQuery), "COVERT-EXFIL-PAYLOAD", "covert EDNS0 option payload must be stripped")
	<-events
}

func TestEvaluateDNSQuery_BlocksUnlistedDomainWithNXDOMAIN(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.anthropic.com"},
	})
	events := make(chan api.Event, 4)

	for _, domain := range []string{
		"exfil.evil.example",
		"vault.ops-deadbeef.internal",
		"api.anthropic.com.evil.example",
	} {
		t.Run(domain, func(t *testing.T) {
			query := makeDNSQuery(0xBEEF, dnsTypeA, domain)
			upstreamQuery, resp, allow := evaluateDNSQuery(query, pol, events)
			assert.False(t, allow)
			assert.Nil(t, upstreamQuery)
			require.GreaterOrEqual(t, len(resp), dnsHeaderSize)

			assert.Equal(t, uint16(0xBEEF), binary.BigEndian.Uint16(resp[0:2]), "txid must match")
			assert.Equal(t, byte(0x80), resp[2]&0x80, "QR flag must be set")
			assert.Equal(t, dnsRcodeNXDomain, resp[3]&0x0F, "RCODE must be NXDOMAIN")
			assert.Equal(t, uint16(1), binary.BigEndian.Uint16(resp[4:6]), "QDCOUNT must be 1")
			assert.Equal(t, uint16(0), binary.BigEndian.Uint16(resp[6:8]), "ANCOUNT must be 0")

			select {
			case ev := <-events:
				require.Equal(t, "dns", ev.Type)
				require.NotNil(t, ev.DNS)
				assert.Equal(t, domain, ev.DNS.Query)
				assert.Equal(t, "A", ev.DNS.QueryType)
				assert.True(t, ev.DNS.Blocked)
				assert.Contains(t, ev.DNS.BlockReason, "allowlist")
			case <-time.After(time.Second):
				t.Fatal("expected blocked DNS event")
			}
		})
	}
}

func TestEvaluateDNSQuery_BlocksNonAddressTypesAndNonINETClass(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.anthropic.com"},
	})
	events := make(chan api.Event, 12)

	for _, tc := range []struct {
		qtype uint16
		name  string
	}{
		{dnsTypeTXT, "TXT"},
		{dnsTypeCNAME, "CNAME"},
		{dnsTypeSRV, "SRV"},
		{dnsTypeANY, "ANY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := makeDNSQuery(0x4242, tc.qtype, "api.anthropic.com")
			upstreamQuery, resp, allow := evaluateDNSQuery(query, pol, events)
			assert.False(t, allow)
			assert.Nil(t, upstreamQuery)
			require.GreaterOrEqual(t, len(resp), dnsHeaderSize)
			assert.Equal(t, dnsRcodeNXDomain, resp[3]&0x0F)

			ev := <-events
			require.NotNil(t, ev.DNS)
			assert.Equal(t, tc.name, ev.DNS.QueryType)
			assert.True(t, ev.DNS.Blocked)
			assert.Contains(t, ev.DNS.BlockReason, "type")
		})
	}

	// CHAOS class (QCLASS=3) on an allowed host must also be rejected.
	chaosQuery := makeDNSQueryWithClass(0x4343, dnsTypeA, 3, "api.anthropic.com")
	upstreamQuery, resp, allow := evaluateDNSQuery(chaosQuery, pol, events)
	assert.False(t, allow)
	assert.Nil(t, upstreamQuery)
	require.GreaterOrEqual(t, len(resp), dnsHeaderSize)
	assert.Equal(t, dnsRcodeNXDomain, resp[3]&0x0F)
	ev := <-events
	assert.True(t, ev.DNS.Blocked)
	assert.Contains(t, ev.DNS.BlockReason, "class")
}

func TestEvaluateDNSQuery_RejectsSmugglingAndMalformedEvenWithoutAllowlist(t *testing.T) {
	openPol := policy.NewEngine(&api.NetworkConfig{})
	events := make(chan api.Event, 16)

	t.Run("multi_question_qdcount_2_rejected", func(t *testing.T) {
		msg := dnsmessage.Message{
			Header: dnsmessage.Header{ID: 0x3131, RecursionDesired: true},
			Questions: []dnsmessage.Question{
				{Name: dnsmessage.MustNewName("api.anthropic.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				{Name: dnsmessage.MustNewName("secret.evil.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET},
			},
		}
		pkt, err := msg.Pack()
		require.NoError(t, err)

		upstreamQuery, resp, allow := evaluateDNSQuery(pkt, openPol, events)
		assert.False(t, allow)
		assert.Nil(t, upstreamQuery)
		require.Len(t, resp, dnsHeaderSize)
		assert.Equal(t, dnsRcodeFormErr, resp[3]&0x0F)
		ev := <-events
		assert.True(t, ev.DNS.Blocked)
	})

	t.Run("qr_response_packet_dropped_and_logged", func(t *testing.T) {
		pkt := makeDNSQuery(0x5151, dnsTypeA, "example.com")
		pkt[2] |= 0x80 // QR=1
		upstreamQuery, resp, allow := evaluateDNSQuery(pkt, openPol, events)
		assert.False(t, allow)
		assert.Nil(t, upstreamQuery)
		assert.Nil(t, resp, "must not reply to QR=1 packets")
		ev := <-events
		assert.True(t, ev.DNS.Blocked)
	})

	t.Run("non_query_opcode_rejected", func(t *testing.T) {
		pkt := makeDNSQuery(0x6161, dnsTypeA, "example.com")
		pkt[2] |= (5 << 3) // OPCODE=5 (UPDATE)
		upstreamQuery, resp, allow := evaluateDNSQuery(pkt, openPol, events)
		assert.False(t, allow)
		assert.Nil(t, upstreamQuery)
		require.Len(t, resp, dnsHeaderSize)
		assert.Equal(t, dnsRcodeFormErr, resp[3]&0x0F)
		ev := <-events
		assert.True(t, ev.DNS.Blocked)
	})

	t.Run("embedded_dot_in_single_wire_label_rejected", func(t *testing.T) {
		var pkt []byte
		var hdr [12]byte
		binary.BigEndian.PutUint16(hdr[0:2], 0x7171)
		binary.BigEndian.PutUint16(hdr[4:6], 1)
		pkt = append(pkt, hdr[:]...)
		badLabel := "api.anthropic.com"
		pkt = append(pkt, byte(len(badLabel)))
		pkt = append(pkt, []byte(badLabel)...)
		pkt = append(pkt, 0x00, 0x00, 0x01, 0x00, 0x01)

		upstreamQuery, resp, allow := evaluateDNSQuery(pkt, openPol, events)
		assert.False(t, allow)
		assert.Nil(t, upstreamQuery)
		require.Len(t, resp, dnsHeaderSize)
		assert.Equal(t, dnsRcodeFormErr, resp[3]&0x0F)
		ev := <-events
		assert.True(t, ev.DNS.Blocked)
	})

	t.Run("truncated_and_pointer_loop_logged_even_when_not_enforcing", func(t *testing.T) {
		upstreamQuery, resp, allow := evaluateDNSQuery([]byte{0x01, 0x02}, openPol, events)
		assert.False(t, allow)
		assert.Nil(t, upstreamQuery)
		assert.Nil(t, resp)
		ev := <-events
		assert.True(t, ev.DNS.Blocked)

		loopPkt := make([]byte, 18)
		binary.BigEndian.PutUint16(loopPkt[0:2], 0x9999)
		binary.BigEndian.PutUint16(loopPkt[4:6], 1)
		loopPkt[12] = 0xC0
		loopPkt[13] = 0x0C
		upstreamQuery, resp, allow = evaluateDNSQuery(loopPkt, openPol, events)
		assert.False(t, allow)
		assert.Nil(t, upstreamQuery)
		require.Len(t, resp, dnsHeaderSize)
		assert.Equal(t, dnsRcodeFormErr, resp[3]&0x0F)
		ev = <-events
		assert.True(t, ev.DNS.Blocked)
	})
}

func TestEvaluateDNSQuery_LogsWithoutBlockingWhenNoAllowlist(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{})
	events := make(chan api.Event, 4)

	upstreamQuery, resp, allow := evaluateDNSQuery(makeDNSQuery(0x0001, dnsTypeTXT, "example.com"), pol, events)
	assert.True(t, allow)
	assert.Nil(t, resp)
	assert.NotEmpty(t, upstreamQuery)

	ev := <-events
	require.Equal(t, "dns", ev.Type)
	require.NotNil(t, ev.DNS)
	assert.Equal(t, "example.com", ev.DNS.Query)
	assert.Equal(t, "TXT", ev.DNS.QueryType)
	assert.False(t, ev.DNS.Blocked)
}

func TestHandleTCPDNSConn_EnforcesPolicyAndRelaysAllowed(t *testing.T) {
	// Start a local stub TCP DNS server returning 93.184.216.34 for allowed queries.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpLn.Close()

	go func() {
		for {
			c, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, readErr := io.ReadFull(conn, lb[:]); readErr != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, readErr := io.ReadFull(conn, q); readErr != nil {
					return
				}
				var p dnsmessage.Parser
				hdr, startErr := p.Start(q)
				if startErr != nil {
					return
				}
				qs, _ := p.AllQuestions()
				respMsg := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID:                 hdr.ID,
						Response:           true,
						RecursionDesired:   hdr.RecursionDesired,
						RecursionAvailable: true,
					},
					Questions: qs,
					Answers: []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{
							Name:  qs[0].Name,
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
							TTL:   60,
						},
						Body: &dnsmessage.AResource{
							A: [4]byte{93, 184, 216, 34},
						},
					}},
				}
				packed, _ := respMsg.Pack()
				_ = writeTCPDNSFrame(conn, packed, time.Second)
			}(c)
		}
	}()

	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.anthropic.com"},
	})
	events := make(chan api.Event, 8)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go handleTCPDNSConn(serverConn, []string{tcpLn.Addr().String()}, pol, events)

	// 1. Blocked TXT query over TCP/53 receives NXDOMAIN without contacting upstream.
	blockedQuery := makeDNSQuery(0xA001, dnsTypeTXT, "api.anthropic.com")
	require.NoError(t, writeTCPDNSFrame(clientConn, blockedQuery, time.Second))

	var lenBuf [2]byte
	_, err = io.ReadFull(clientConn, lenBuf[:])
	require.NoError(t, err)
	blockedReply := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	_, err = io.ReadFull(clientConn, blockedReply)
	require.NoError(t, err)
	assert.Equal(t, dnsRcodeNXDomain, blockedReply[3]&0x0F)
	ev1 := <-events
	assert.True(t, ev1.DNS.Blocked)

	// 2. Allowed A query over same TCP/53 connection succeeds via configured upstream.
	allowedQuery := makeDNSQuery(0xA002, dnsTypeA, "api.anthropic.com")
	require.NoError(t, writeTCPDNSFrame(clientConn, allowedQuery, time.Second))

	_, err = io.ReadFull(clientConn, lenBuf[:])
	require.NoError(t, err)
	allowedReply := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	_, err = io.ReadFull(clientConn, allowedReply)
	require.NoError(t, err)
	assert.Equal(t, byte(0), allowedReply[3]&0x0F, "expected NOERROR")
	assert.Equal(t, uint16(1), binary.BigEndian.Uint16(allowedReply[6:8]), "expected 1 answer")
	ev2 := <-events
	assert.False(t, ev2.DNS.Blocked)
	assert.Equal(t, "api.anthropic.com", ev2.DNS.Query)
}

func TestEvaluateDNSQuery_BlocksAllWhenDefaultDenyOrAfterRemovingLastHost(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{
		DefaultDeny: true,
	})
	events := make(chan api.Event, 4)

	upstreamQuery, resp, allow := evaluateDNSQuery(makeDNSQuery(0x7777, dnsTypeA, "example.com"), pol, events)
	assert.False(t, allow)
	assert.Nil(t, upstreamQuery)
	require.GreaterOrEqual(t, len(resp), dnsHeaderSize)
	assert.Equal(t, dnsRcodeNXDomain, resp[3]&0x0F)
	ev := <-events
	require.NotNil(t, ev.DNS)
	assert.True(t, ev.DNS.Blocked)

	polRuntime := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.anthropic.com"},
	})
	polRuntime.RemoveAllowedHosts("api.anthropic.com")
	upstreamQuery, resp, allow = evaluateDNSQuery(makeDNSQuery(0x7778, dnsTypeA, "api.anthropic.com"), polRuntime, events)
	assert.False(t, allow)
	assert.Nil(t, upstreamQuery)
	assert.Equal(t, dnsRcodeNXDomain, resp[3]&0x0F)
	ev = <-events
	assert.True(t, ev.DNS.Blocked)
}
