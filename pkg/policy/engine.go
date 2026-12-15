package policy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/jingkaihe/matchlock/pkg/api"
)

type Engine struct {
	mu                sync.RWMutex
	blockPrivateIPs   bool
	allowedHosts      []string
	secrets           map[string]api.Secret
	placeholders      map[string]string
	networkRules      []compiledNetworkRule
	networkHook       networkHookInvoker
	allowlistEnforced bool
}

func NewEngine(config *api.NetworkConfig) *Engine {
	if config == nil {
		config = &api.NetworkConfig{}
	}

	secrets := make(map[string]api.Secret, len(config.Secrets))
	placeholders := make(map[string]string, len(config.Secrets))
	for name, secret := range config.Secrets {
		placeholder := secret.Placeholder
		if placeholder == "" {
			placeholder = generatePlaceholder()
		}
		secrets[name] = api.Secret{
			Value:       secret.Value,
			Placeholder: placeholder,
			Hosts:       normalizeHostList(secret.Hosts),
		}
		placeholders[name] = placeholder
	}

	allowed := normalizeHostList(config.AllowedHosts)

	return &Engine{
		blockPrivateIPs:   config.BlockPrivateIPs,
		allowedHosts:      allowed,
		secrets:           secrets,
		placeholders:      placeholders,
		networkRules:      compileNetworkRules(config.Interception),
		networkHook:       newNetworkHookInvoker(config),
		allowlistEnforced: config.DefaultDeny || len(allowed) > 0,
	}
}

func normalizeHostList(hosts []string) []string {
	if len(hosts) == 0 {
		return nil
	}
	normalized := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		host := NormalizeHost(raw)
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		normalized = append(normalized, host)
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

// SetNetworkHookInvoker overrides the SDK-local network hook invoker.
// This is primarily intended for testing.
func (e *Engine) SetNetworkHookInvoker(invoker networkHookInvoker) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.networkHook = invoker
}

func generatePlaceholder() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return api.GeneratedSecretPlaceholderPrefix + hex.EncodeToString(b)
}

func (e *Engine) GetPlaceholder(name string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.placeholders[name]
}

func (e *Engine) GetPlaceholders() map[string]string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := make(map[string]string, len(e.placeholders))
	for k, v := range e.placeholders {
		result[k] = v
	}
	return result
}

func (e *Engine) AddAllowedHosts(hosts ...string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	existing := make(map[string]struct{}, len(e.allowedHosts))
	for _, host := range e.allowedHosts {
		existing[host] = struct{}{}
	}

	next := make([]string, len(e.allowedHosts), len(e.allowedHosts)+len(hosts))
	copy(next, e.allowedHosts)

	added := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		host := NormalizeHost(raw)
		if host == "" {
			continue
		}
		if _, ok := existing[host]; ok {
			continue
		}
		next = append(next, host)
		existing[host] = struct{}{}
		added = append(added, host)
	}

	if len(added) > 0 {
		e.allowedHosts = next
		e.allowlistEnforced = true
	}

	return added
}

func (e *Engine) RemoveAllowedHosts(hosts ...string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.allowedHosts) == 0 {
		return nil
	}

	toRemove := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		host := NormalizeHost(raw)
		if host == "" {
			continue
		}
		toRemove[host] = struct{}{}
	}
	if len(toRemove) == 0 {
		return nil
	}

	next := make([]string, 0, len(e.allowedHosts))
	removed := make([]string, 0, len(toRemove))
	removedSet := make(map[string]struct{}, len(toRemove))
	for _, host := range e.allowedHosts {
		if _, ok := toRemove[host]; ok {
			if _, seen := removedSet[host]; !seen {
				removed = append(removed, host)
				removedSet[host] = struct{}{}
			}
			continue
		}
		next = append(next, host)
	}
	if len(next) == 0 {
		e.allowedHosts = nil
	} else {
		e.allowedHosts = next
	}
	return removed
}

func (e *Engine) AllowedHosts() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if len(e.allowedHosts) == 0 {
		return nil
	}
	out := make([]string, len(e.allowedHosts))
	copy(out, e.allowedHosts)
	return out
}

func (e *Engine) BlockPrivateIPs() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.blockPrivateIPs
}

func (e *Engine) HasAllowedHosts() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.allowlistEnforced
}

// IsHostPatternAllowed checks whether host matches the configured allowlist
// patterns without performing any host-side DNS lookup. This is used by the
// DNS interceptor so checking a guest query never leaks the queried domain
// upstream through the host resolver.
func (e *Engine) IsHostPatternAllowed(host string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if !e.allowlistEnforced {
		return true
	}

	normalized := NormalizeHost(host)
	if normalized == "" {
		return false
	}
	for _, pattern := range e.allowedHosts {
		if matchAllowPattern(pattern, normalized) {
			return true
		}
	}
	return false
}

// IsHostAllowed evaluates whether host is permitted by policy without performing
// any host-side DNS lookup. Literal IP targets are validated against private and
// bogon prefixes immediately; domain names are resolved and IP-validated once at
// dial time by safeDialer after passing allowlist matching.
func (e *Engine) IsHostAllowed(host string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.blockPrivateIPs && isPrivateIP(host) {
		return false
	}

	normalized := NormalizeHost(host)
	if normalized == "" {
		return false
	}

	if !e.allowlistEnforced {
		return true
	}

	for _, pattern := range e.allowedHosts {
		if matchAllowPattern(pattern, normalized) {
			return true
		}
	}

	return false
}

func (e *Engine) OnRequest(req *http.Request, host string) (*http.Request, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	normalized := NormalizeHost(host)

	if err := e.applyBeforeNetworkRules(req, normalized); err != nil {
		return nil, err
	}

	for name, secret := range e.secrets {
		if !e.isSecretAllowedForHost(name, normalized) {
			if e.requestContainsPlaceholder(req, secret.Placeholder) {
				return nil, api.ErrSecretLeak
			}
			continue
		}
		e.replaceInRequest(req, secret.Placeholder, secret.Value)
	}

	return req, nil
}

func (e *Engine) OnResponse(resp *http.Response, req *http.Request, host string) (*http.Response, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	normalized := NormalizeHost(host)
	return e.applyAfterNetworkRules(resp, req, normalized)
}

func (e *Engine) isSecretAllowedForHost(secretName, normalizedHost string) bool {
	secret, ok := e.secrets[secretName]
	if !ok {
		return false
	}

	if len(secret.Hosts) == 0 {
		return true
	}

	for _, pattern := range secret.Hosts {
		if matchAllowPattern(pattern, normalizedHost) {
			return true
		}
	}

	return false
}

func (e *Engine) requestContainsPlaceholder(req *http.Request, placeholder string) bool {
	for _, values := range req.Header {
		for _, v := range values {
			if strings.Contains(v, placeholder) {
				return true
			}
			if basicValueContainsPlaceholder(v, placeholder) {
				return true
			}
		}
	}

	if req.URL != nil {
		if strings.Contains(req.URL.String(), placeholder) {
			return true
		}
	}

	return false
}

// replaceInRequest substitutes the placeholder with the real secret in headers
// and URL query params only. We intentionally skip the request body because the
// body is processed by the remote server's application layer, which may log or
// echo it back in responses — leaking the real secret into the VM.
func (e *Engine) replaceInRequest(req *http.Request, placeholder, value string) {
	for key, values := range req.Header {
		for i, v := range values {
			if strings.Contains(v, placeholder) {
				req.Header[key][i] = strings.ReplaceAll(v, placeholder, value)
				continue
			}
			if replaced, ok := replaceBasicAuthPlaceholder(v, placeholder, value); ok {
				req.Header[key][i] = replaced
			}
		}
	}

	if req.URL != nil {
		if strings.Contains(req.URL.RawQuery, placeholder) {
			req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, placeholder, value)
		}
	}
}

func basicValueContainsPlaceholder(value, placeholder string) bool {
	decoded, ok := decodeBasicAuthHeader(value)
	if !ok {
		return false
	}
	return strings.Contains(decoded, placeholder)
}

func replaceBasicAuthPlaceholder(value, placeholder, replacement string) (string, bool) {
	decoded, ok := decodeBasicAuthHeader(value)
	if !ok || !strings.Contains(decoded, placeholder) {
		return "", false
	}
	replaced := strings.ReplaceAll(decoded, placeholder, replacement)
	encoded := base64.StdEncoding.EncodeToString([]byte(replaced))
	return "Basic " + encoded, true
}

func decodeBasicAuthHeader(value string) (string, bool) {
	prefix, encoded, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(strings.TrimSpace(prefix), "Basic") {
		return "", false
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func isLiteralIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func matchAllowPattern(pattern, normalizedHost string) bool {
	normalizedPattern := NormalizeHost(pattern)
	if normalizedPattern == "" || normalizedHost == "" {
		return false
	}
	if isLiteralIP(normalizedHost) && strings.Contains(normalizedPattern, "*") {
		return false
	}
	return matchGlob(normalizedPattern, normalizedHost)
}

func matchGlob(pattern, str string) bool {
	if pattern == "*" {
		return true
	}

	// Simple prefix wildcard: *.example.com
	if strings.HasPrefix(pattern, "*.") && !strings.Contains(pattern[2:], "*") {
		suffix := pattern[1:]
		return strings.HasSuffix(str, suffix)
	}

	// Simple suffix wildcard: example.*
	if strings.HasSuffix(pattern, ".*") && !strings.Contains(pattern[:len(pattern)-2], "*") {
		prefix := pattern[:len(pattern)-2]
		return strings.HasPrefix(str, prefix+".")
	}

	// General glob matching with * as wildcard
	if strings.Contains(pattern, "*") {
		return matchWildcard(pattern, str)
	}

	return pattern == str
}

// matchWildcard handles patterns with * wildcards anywhere
func matchWildcard(pattern, str string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == str
	}

	// Check prefix (before first *)
	if parts[0] != "" && !strings.HasPrefix(str, parts[0]) {
		return false
	}
	str = str[len(parts[0]):]

	// Check suffix (after last *)
	lastPart := parts[len(parts)-1]
	if lastPart != "" && !strings.HasSuffix(str, lastPart) {
		return false
	}
	if lastPart != "" {
		str = str[:len(str)-len(lastPart)]
	}

	// Check middle parts in order
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(str, parts[i])
		if idx < 0 {
			return false
		}
		str = str[idx+len(parts[i]):]
	}

	return true
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this" network (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT (incl. Alibaba IMDS 100.100.100.200)
	netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local (incl. AWS/GCP/Azure/Scaleway IMDS)
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments / DS-Lite
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking / VPN FakeIP
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // IPv4 reserved / broadcast
	netip.MustParsePrefix("::/128"),          // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),         // IPv6 loopback
	netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT IPv4-translated IPv6
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 Well-Known NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
	netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
	netip.MustParsePrefix("2001:2::/48"),     // RFC 5180 Benchmarking
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
	netip.MustParsePrefix("fc00::/7"),        // RFC 4193 IPv6 ULA (incl. fd00:ec2::254, fd00:42::42)
	netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
}

// IsBlockedIP reports whether addr belongs to a private, loopback, link-local,
// CGNAT, NAT64/transition, multicast, unspecified, special-use, or cloud-metadata
// range, or carries an IPv6 scope zone identifier. IPv4-mapped IPv6 addresses
// (e.g. ::ffff:169.254.169.254) are unmapped before matching.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	unmapped := addr.Unmap().WithZone("")
	if !unmapped.IsGlobalUnicast() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(unmapped) {
			return true
		}
	}
	return false
}

// StripHostPort trims surrounding whitespace and removes an optional port and IPv6 brackets.
func StripHostPort(host string) string {
	trimmed := strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return h
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}

// NormalizeHost canonicalizes a hostname, IP literal, or host glob pattern by
// stripping whitespace, optional port/brackets, trailing FQDN dots, and lowercasing.
func NormalizeHost(host string) string {
	cleaned := strings.TrimRight(StripHostPort(host), ".")
	if cleaned == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(cleaned); err == nil {
		if addr.Zone() != "" {
			return addr.Unmap().WithZone(addr.Zone()).String()
		}
		return addr.Unmap().String()
	}
	return strings.ToLower(cleaned)
}

func isPrivateIP(host string) bool {
	cleaned := strings.TrimRight(StripHostPort(host), ".")
	addr, err := netip.ParseAddr(cleaned)
	if err != nil {
		return false
	}
	return IsBlockedIP(addr)
}
