package net

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jingkaihe/matchlock/internal/errx"
	"github.com/jingkaihe/matchlock/pkg/policy"
)

const defaultDialTimeout = 30 * time.Second

type lookupNetIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)
type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// safeDialer resolves hostnames once, validates every resolved IP against the
// policy's private/bogon blocklist, and dials the validated IP literal directly
// so a second DNS lookup cannot rebind to a blocked address (TOCTOU).
type safeDialer struct {
	lookup  lookupNetIPFunc
	dial    dialContextFunc
	rootCAs *x509.CertPool // nil uses system roots; injectable for tests
}

func newSafeDialer() *safeDialer {
	d := &net.Dialer{Timeout: defaultDialTimeout}
	return &safeDialer{
		lookup: net.DefaultResolver.LookupNetIP,
		dial:   d.DialContext,
	}
}

func (d *safeDialer) dialTCP(ctx context.Context, pol *policy.Engine, host string, port int) (net.Conn, error) {
	cleanHost := strings.TrimRight(policy.StripHostPort(host), ".")
	if cleanHost == "" {
		return nil, errx.With(ErrBlockedIP, ": empty host")
	}
	portStr := strconv.Itoa(port)
	blockPrivate := pol != nil && pol.BlockPrivateIPs()

	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		if blockPrivate && policy.IsBlockedIP(addr) {
			return nil, errx.With(ErrBlockedIP, ": %s", addr.String())
		}
		// Never forward a guest-supplied IPv6 zone identifier to the host dialer.
		return d.dial(ctx, "tcp", net.JoinHostPort(addr.Unmap().WithZone("").String(), portStr))
	}

	addrs, err := d.lookup(ctx, "ip", cleanHost)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errx.With(ErrBlockedIP, ": %s resolved to no addresses", cleanHost)
	}

	// Reject the entire lookup if ANY returned IP is blocked (stops multi-record bypass).
	if blockPrivate {
		for _, addr := range addrs {
			if policy.IsBlockedIP(addr) {
				return nil, errx.With(ErrBlockedIP, ": %s resolved to blocked IP %s", cleanHost, addr.Unmap().String())
			}
		}
	}

	// Dial the pinned, validated IP literal directly so no second DNS lookup runs.
	var lastErr error
	for _, addr := range addrs {
		conn, dialErr := d.dial(ctx, "tcp", net.JoinHostPort(addr.Unmap().WithZone("").String(), portStr))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func (d *safeDialer) dialTLS(ctx context.Context, pol *policy.Engine, serverName string, port int) (*tls.Conn, error) {
	rawConn, err := d.dialTCP(ctx, pol, serverName, port)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: policy.NormalizeHost(serverName),
		RootCAs:    d.rootCAs,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tlsConn, nil
}
