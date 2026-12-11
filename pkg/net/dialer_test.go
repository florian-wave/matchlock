package net

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSafeDialer_RejectsMultiRecordPrivateIP(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{BlockPrivateIPs: true})
	var dialCalled atomic.Bool

	d := &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("169.254.169.254"),
			}, nil
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCalled.Store(true)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	conn, err := d.dialTCP(context.Background(), pol, "rebind.example.com", 443)
	require.Nil(t, conn)
	require.ErrorIs(t, err, ErrBlockedIP)
	assert.False(t, dialCalled.Load(), "must not dial when any resolved IP is blocked")
}

func TestSafeDialer_PinsResolvedIPAgainstRebinding(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{BlockPrivateIPs: true})
	var lookups atomic.Int32
	var dialedAddr string

	d := &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			if lookups.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			// Simulate TTL-0 rebind on a second lookup.
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
		dial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialedAddr = address
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	conn, err := d.dialTCP(context.Background(), pol, "example.com:80", 80)
	require.NoError(t, err)
	_ = conn.Close()

	assert.Equal(t, int32(1), lookups.Load(), "must resolve hostname exactly once")
	assert.Equal(t, "93.184.216.34:80", dialedAddr, "must dial validated IP literal directly")
}

func TestSafeDialer_RejectsBlockedLiteralsAndMappedIPv6(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{BlockPrivateIPs: true})
	d := &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			t.Fatal("literal IP must not trigger DNS lookup")
			return nil, nil
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			t.Fatal("blocked literal IP must not dial")
			return nil, nil
		},
	}

	blocked := []string{
		"127.0.0.1",
		"127.0.0.1.",
		"169.254.169.254",
		"100.100.100.200",
		"198.18.0.1",
		"0.0.0.0",
		"::1",
		"[::1]:443",
		"[::1%lo0]:80",
		"[fe80::1%en0]:443",
		"[fd00:ec2::254%ens5]:80",
		"fd00:ec2::254",
		"::ffff:169.254.169.254",
		"64:ff9b::a9fe:a9fe",
		"2002:a9fe:a9fe::1",
		"::169.254.169.254",
	}

	for _, target := range blocked {
		t.Run(target, func(t *testing.T) {
			conn, err := d.dialTCP(context.Background(), pol, target, 443)
			require.Nil(t, conn)
			require.ErrorIs(t, err, ErrBlockedIP)
		})
	}
}

func TestSafeDialer_AllowsPrivateIPWhenDisabled(t *testing.T) {
	pol := policy.NewEngine(&api.NetworkConfig{BlockPrivateIPs: false})
	var dialedAddr string

	d := &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialedAddr = address
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}

	conn, err := d.dialTCP(context.Background(), pol, "local.test", 8080)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "127.0.0.1:8080", dialedAddr)
}

func TestHTTPInterceptor_BlocksDomainFrontingInHTTPS(t *testing.T) {
	caPool, err := NewCAPool()
	require.NoError(t, err)

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(caPool.CACertPEM()))

	// Start a local TLS server impersonating allowed.example using the test CA.
	srvCert, err := caPool.GetCertificate("allowed.example")
	require.NoError(t, err)
	upstreamLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*srvCert},
	})
	require.NoError(t, err)
	defer upstreamLn.Close()

	go func() {
		conn, acceptErr := upstreamLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadString('\n')
	}()

	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts:    []string{"allowed.example"},
		BlockPrivateIPs: false,
	})
	events := make(chan api.Event, 4)
	interceptor := NewHTTPInterceptor(pol, events, caPool)

	upstreamAddr := upstreamLn.Addr().String()
	interceptor.dialer = &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.DialTimeout("tcp", upstreamAddr, 5*time.Second)
		},
		rootCAs: roots,
	}

	clientRaw, serverRaw := net.Pipe()
	go interceptor.HandleHTTPS(serverRaw, "127.0.0.1", 443)

	tlsClient := tls.Client(clientRaw, &tls.Config{
		ServerName: "allowed.example",
		RootCAs:    roots,
	})
	require.NoError(t, tlsClient.Handshake())

	// Send mismatched Host header inside an allowed SNI tunnel.
	_, err = tlsClient.Write([]byte("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"))
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(tlsClient), nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	_ = tlsClient.Close()

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	select {
	case ev := <-events:
		require.NotNil(t, ev.Network)
		assert.True(t, ev.Network.Blocked)
		assert.Contains(t, ev.Network.BlockReason, "SNI")
	case <-time.After(time.Second):
		t.Fatal("expected blocked event for SNI/Host mismatch")
	}
}

func TestHTTPInterceptor_BlocksPrivateIPOnDial(t *testing.T) {
	caPool, err := NewCAPool()
	require.NoError(t, err)

	polStrict := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts:    []string{"rebind.example"},
		BlockPrivateIPs: true,
	})
	eventsStrict := make(chan api.Event, 4)
	httpInt := NewHTTPInterceptor(polStrict, eventsStrict, caPool)
	httpInt.dialer = &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			t.Fatal("must not dial blocked IP")
			return nil, nil
		},
	}

	cClient, cServer := net.Pipe()
	go httpInt.HandleHTTP(cServer, "93.184.216.34", 80)

	_, err = cClient.Write([]byte("GET / HTTP/1.1\r\nHost: rebind.example\r\n\r\n"))
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(cClient), nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	_ = cClient.Close()

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	select {
	case ev := <-eventsStrict:
		require.NotNil(t, ev.Network)
		assert.True(t, ev.Network.Blocked)
		assert.True(t, strings.Contains(ev.Network.BlockReason, ErrBlockedIP.Error()))
	case <-time.After(time.Second):
		t.Fatal("expected blocked event for private IP dial")
	}
	httpInt.Close()
}

func TestHTTPInterceptor_RejectsMissingAndPortSkewedHostHeaders(t *testing.T) {
	caPool, err := NewCAPool()
	require.NoError(t, err)

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(caPool.CACertPEM()))

	srvCert, err := caPool.GetCertificate("allowed.example")
	require.NoError(t, err)
	upstreamLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{*srvCert},
	})
	require.NoError(t, err)
	defer upstreamLn.Close()

	go func() {
		for {
			conn, acceptErr := upstreamLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, readErr := http.ReadRequest(bufio.NewReader(c))
				if readErr != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " +
					"2\r\nX-Seen-Host: " + req.Host + "\r\nConnection: close\r\n\r\nok"))
			}(conn)
		}
	}()

	pol := policy.NewEngine(&api.NetworkConfig{
		AllowedHosts:    []string{"allowed.example"},
		BlockPrivateIPs: false,
	})
	events := make(chan api.Event, 8)
	interceptor := NewHTTPInterceptor(pol, events, caPool)
	defer interceptor.Close()

	upstreamAddr := upstreamLn.Addr().String()
	interceptor.dialer = &safeDialer{
		lookup: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.DialTimeout("tcp", upstreamAddr, 5*time.Second)
		},
		rootCAs: roots,
	}

	t.Run("https_missing_host_http11_rejected", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		go interceptor.HandleHTTPS(serverRaw, "127.0.0.1", 443)

		tlsClient := tls.Client(clientRaw, &tls.Config{
			ServerName: "allowed.example",
			RootCAs:    roots,
		})
		require.NoError(t, tlsClient.Handshake())
		_, err := tlsClient.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		require.NoError(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(tlsClient), nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		_ = tlsClient.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("https_port_skew_rejected", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		go interceptor.HandleHTTPS(serverRaw, "127.0.0.1", 443)

		tlsClient := tls.Client(clientRaw, &tls.Config{
			ServerName: "allowed.example",
			RootCAs:    roots,
		})
		require.NoError(t, tlsClient.Handshake())
		_, err := tlsClient.Write([]byte("GET / HTTP/1.1\r\nHost: allowed.example:8443\r\n\r\n"))
		require.NoError(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(tlsClient), nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		_ = tlsClient.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("https_http10_empty_host_aligned_to_sni", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		go interceptor.HandleHTTPS(serverRaw, "127.0.0.1", 443)

		tlsClient := tls.Client(clientRaw, &tls.Config{
			ServerName: "allowed.example",
			RootCAs:    roots,
		})
		require.NoError(t, tlsClient.Handshake())
		_, err := tlsClient.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		require.NoError(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(tlsClient), nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		_ = tlsClient.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "allowed.example", resp.Header.Get("X-Seen-Host"))
	})

	t.Run("http_port_skew_rejected", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		go interceptor.HandleHTTP(serverRaw, "127.0.0.1", 80)

		_, err := clientRaw.Write([]byte("GET / HTTP/1.1\r\nHost: allowed.example:8080\r\n\r\n"))
		require.NoError(t, err)

		resp, err := http.ReadResponse(bufio.NewReader(clientRaw), nil)
		require.NoError(t, err)
		_ = resp.Body.Close()
		_ = clientRaw.Close()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})
}
