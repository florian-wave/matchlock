package net

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/jingkaihe/matchlock/pkg/policy"
)

type HTTPInterceptor struct {
	policy   *policy.Engine
	events   chan api.Event
	caPool   *CAPool
	connPool *upstreamConnPool
	dialer   *safeDialer
}

func NewHTTPInterceptor(pol *policy.Engine, events chan api.Event, caPool *CAPool) *HTTPInterceptor {
	return &HTTPInterceptor{
		policy:   pol,
		events:   events,
		caPool:   caPool,
		connPool: newUpstreamConnPool(),
		dialer:   newSafeDialer(),
	}
}

func (i *HTTPInterceptor) Close() {
	if i != nil && i.connPool != nil {
		i.connPool.Close()
	}
}

// validateRequestHostPort verifies that an explicit port in an HTTP Host header
// (if present) is well-formed and matches dstPort.
func validateRequestHostPort(rawHost string, dstPort int) bool {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return false
	}

	if h, portStr, err := net.SplitHostPort(trimmed); err == nil {
		if h == "" {
			return false
		}
		port, convErr := strconv.Atoi(portStr)
		return convErr == nil && port == dstPort
	}

	if strings.HasPrefix(trimmed, "[") {
		return strings.HasSuffix(trimmed, "]") && len(trimmed) > 2
	}
	// In HTTP Host headers, unbracketed colons indicate a malformed host:port.
	return !strings.Contains(trimmed, ":")
}

func (i *HTTPInterceptor) HandleHTTP(guestConn net.Conn, dstIP string, dstPort int) {
	defer guestConn.Close()

	guestReader := bufio.NewReader(guestConn)

	for {
		req, err := http.ReadRequest(guestReader)
		if err != nil {
			return
		}

		start := time.Now()

		rawHost := strings.TrimSpace(req.Host)
		host := rawHost
		if rawHost == "" {
			if req.ProtoAtLeast(1, 1) {
				i.emitBlockedEvent(req, dstIP, "missing Host header in HTTP/1.1 request")
				writeHTTPError(guestConn, http.StatusBadRequest, "Missing Host header")
				return
			}
			host = dstIP
		} else if !validateRequestHostPort(rawHost, dstPort) {
			i.emitBlockedEvent(req, rawHost, "Host header port does not match destination port")
			writeHTTPError(guestConn, http.StatusBadRequest, "Invalid Host header")
			return
		}

		if !i.policy.IsHostAllowed(host) {
			i.emitBlockedEvent(req, host, "host not in allowlist")
			writeHTTPError(guestConn, http.StatusForbidden, "Blocked by policy")
			return
		}

		canonicalHost := policy.NormalizeHost(host)
		modifiedReq, err := i.policy.OnRequest(req, canonicalHost)
		if err != nil {
			i.emitBlockedEvent(req, host, err.Error())
			writeHTTPError(guestConn, http.StatusForbidden, "Blocked by policy")
			return
		}

		targetHost := net.JoinHostPort(canonicalHost, strconv.Itoa(dstPort))

		// Try to reuse an existing upstream connection from the pool.
		pc := i.connPool.get(targetHost)
		if pc == nil {
			dialCtx, cancel := context.WithTimeout(context.Background(), defaultDialTimeout)
			realConn, err := i.dialer.dialTCP(dialCtx, i.policy, canonicalHost, dstPort)
			cancel()
			if err != nil {
				if errors.Is(err, ErrBlockedIP) {
					i.emitBlockedEvent(req, host, err.Error())
					writeHTTPError(guestConn, http.StatusForbidden, "Blocked by policy")
					return
				}
				writeHTTPError(guestConn, http.StatusBadGateway, "Failed to connect")
				return
			}
			pc = &pooledConn{
				conn:   realConn,
				reader: bufio.NewReader(realConn),
			}
		}

		if err := modifiedReq.Write(pc.conn); err != nil {
			pc.conn.Close()
			writeHTTPError(guestConn, http.StatusBadGateway, "Failed to write request")
			return
		}

		resp, err := http.ReadResponse(pc.reader, modifiedReq)
		if err != nil {
			pc.conn.Close()
			return
		}

		modifiedResp, err := i.policy.OnResponse(resp, modifiedReq, canonicalHost)
		if err != nil {
			i.emitBlockedEvent(modifiedReq, host, err.Error())
			writeHTTPError(guestConn, http.StatusForbidden, "Blocked by policy")
			resp.Body.Close()
			pc.conn.Close()
			return
		}

		if isStreamingResponse(modifiedResp) {
			i.emitEvent(modifiedReq, modifiedResp, canonicalHost, time.Since(start))
			err := writeResponseHeadersAndStreamBody(guestConn, modifiedResp)
			resp.Body.Close()
			pc.conn.Close()
			if err != nil {
				return
			}
			return
		}

		duration := time.Since(start)
		i.emitEvent(modifiedReq, modifiedResp, canonicalHost, duration)

		if err := writeResponse(guestConn, modifiedResp); err != nil {
			resp.Body.Close()
			pc.conn.Close()
			return
		}

		resp.Body.Close()

		// Return the connection to the pool if neither side requested close.
		if modifiedReq.Close || modifiedResp.Close {
			pc.conn.Close()
		} else {
			i.connPool.put(targetHost, pc)
		}

		if modifiedReq.Close || modifiedResp.Close {
			return
		}
	}
}

func (i *HTTPInterceptor) HandleHTTPS(guestConn net.Conn, dstIP string, dstPort int) {
	defer guestConn.Close()

	tlsConn := tls.Server(guestConn, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return i.caPool.GetCertificate(hello.ServerName)
		},
		InsecureSkipVerify: true,
	})

	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	serverName := strings.TrimSpace(tlsConn.ConnectionState().ServerName)
	if serverName == "" {
		serverName = dstIP
	}

	if !i.policy.IsHostAllowed(serverName) {
		i.emitBlockedEvent(nil, serverName, "host not in allowlist")
		return
	}

	canonicalServerName := policy.NormalizeHost(serverName)

	dialCtx, cancel := context.WithTimeout(context.Background(), defaultDialTimeout)
	realConn, err := i.dialer.dialTLS(dialCtx, i.policy, canonicalServerName, dstPort)
	cancel()
	if err != nil {
		if errors.Is(err, ErrBlockedIP) {
			i.emitBlockedEvent(nil, serverName, err.Error())
		}
		return
	}
	defer realConn.Close()

	guestReader := bufio.NewReader(tlsConn)
	serverReader := bufio.NewReader(realConn)

	for {
		req, err := http.ReadRequest(guestReader)
		if err != nil {
			return
		}

		rawHost := strings.TrimSpace(req.Host)
		if rawHost == "" {
			if req.ProtoAtLeast(1, 1) {
				i.emitBlockedEvent(req, canonicalServerName, "missing Host header in HTTP/1.1 request")
				writeHTTPError(tlsConn, http.StatusBadRequest, "Missing Host header")
				return
			}
			req.Host = canonicalServerName
			rawHost = canonicalServerName
		} else if !validateRequestHostPort(rawHost, dstPort) {
			i.emitBlockedEvent(req, rawHost, "Host header port does not match destination port")
			writeHTTPError(tlsConn, http.StatusBadRequest, "Invalid Host header")
			return
		}

		// Prevent domain-fronting inside an allowed TLS tunnel (SNI != Host).
		if policy.NormalizeHost(rawHost) != canonicalServerName {
			i.emitBlockedEvent(req, rawHost, "Host header does not match TLS SNI")
			writeHTTPError(tlsConn, http.StatusForbidden, "Blocked by policy")
			return
		}

		start := time.Now()

		modifiedReq, err := i.policy.OnRequest(req, canonicalServerName)
		if err != nil {
			i.emitBlockedEvent(req, canonicalServerName, err.Error())
			writeHTTPError(tlsConn, http.StatusForbidden, "Blocked by policy")
			return
		}

		if err := modifiedReq.Write(realConn); err != nil {
			return
		}

		resp, err := http.ReadResponse(serverReader, modifiedReq)
		if err != nil {
			return
		}

		modifiedResp, err := i.policy.OnResponse(resp, modifiedReq, canonicalServerName)
		if err != nil {
			i.emitBlockedEvent(modifiedReq, canonicalServerName, err.Error())
			writeHTTPError(tlsConn, http.StatusForbidden, "Blocked by policy")
			resp.Body.Close()
			return
		}

		if isStreamingResponse(modifiedResp) {
			i.emitEvent(modifiedReq, modifiedResp, canonicalServerName, time.Since(start))
			if err := writeResponseHeadersAndStreamBody(tlsConn, modifiedResp); err != nil {
				resp.Body.Close()
				return
			}
			resp.Body.Close()
			return
		}

		duration := time.Since(start)
		i.emitEvent(modifiedReq, modifiedResp, canonicalServerName, duration)

		if err := writeResponse(tlsConn, modifiedResp); err != nil {
			resp.Body.Close()
			return
		}

		resp.Body.Close()

		if modifiedReq.Close || modifiedResp.Close {
			return
		}
	}
}

func (i *HTTPInterceptor) emitEvent(req *http.Request, resp *http.Response, host string, duration time.Duration) {
	if i.events == nil {
		return
	}

	var reqBytes, respBytes int64
	if req.ContentLength > 0 {
		reqBytes = req.ContentLength
	}
	if resp.ContentLength > 0 {
		respBytes = resp.ContentLength
	}

	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}

	select {
	case i.events <- api.Event{
		Type:      "network",
		Timestamp: time.Now().Unix(),
		Network: &api.NetworkEvent{
			Method:        req.Method,
			URL:           fmt.Sprintf("%s://%s%s", scheme, host, req.URL.Path),
			Host:          host,
			StatusCode:    resp.StatusCode,
			RequestBytes:  reqBytes,
			ResponseBytes: respBytes,
			DurationMS:    duration.Milliseconds(),
			Blocked:       false,
		},
	}:
	default:
	}
}

func (i *HTTPInterceptor) emitBlockedEvent(req *http.Request, host, reason string) {
	if i.events == nil {
		return
	}

	event := api.Event{
		Type:      "network",
		Timestamp: time.Now().Unix(),
		Network: &api.NetworkEvent{
			Host:        host,
			Blocked:     true,
			BlockReason: reason,
		},
	}

	if req != nil {
		event.Network.Method = req.Method
		event.Network.URL = req.URL.String()
	}

	select {
	case i.events <- event:
	default:
	}
}

func writeHTTPError(conn net.Conn, status int, message string) {
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(message), message)
	io.WriteString(conn, resp)
}

func writeResponse(conn net.Conn, resp *http.Response) error {
	bw := bufio.NewWriterSize(conn, 64*1024)
	if err := resp.Write(bw); err != nil {
		return err
	}
	return bw.Flush()
}

func isStreamingResponse(resp *http.Response) bool {
	ct := resp.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "text/event-stream") {
		return true
	}
	for _, te := range resp.TransferEncoding {
		if te == "chunked" {
			return true
		}
	}
	if resp.ContentLength == -1 && resp.ProtoMajor == 1 && resp.ProtoMinor == 1 {
		return true
	}
	return false
}

func writeResponseHeadersAndStreamBody(conn net.Conn, resp *http.Response) error {
	bw := bufio.NewWriterSize(conn, 4*1024)

	statusLine := fmt.Sprintf("HTTP/%d.%d %d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.StatusCode, http.StatusText(resp.StatusCode))
	if _, err := bw.WriteString(statusLine); err != nil {
		return err
	}

	if err := resp.Header.Write(bw); err != nil {
		return err
	}
	if _, err := bw.WriteString("\r\n"); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}

	buf := make([]byte, 4*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := conn.Write(buf[:n]); writeErr != nil {
				return writeErr
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil
			}
			return readErr
		}
	}
}
