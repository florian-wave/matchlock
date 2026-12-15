package policy

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jingkaihe/matchlock/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEngine_IsHostAllowed_NoRestrictions(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{})

	assert.True(t, engine.IsHostAllowed("example.com"), "All hosts should be allowed when no restrictions")
}

func TestEngine_IsHostAllowed_Allowlist(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.openai.com", "*.anthropic.com"},
	})

	tests := []struct {
		host    string
		allowed bool
	}{
		{"api.openai.com", true},
		{"api.anthropic.com", true},
		{"console.anthropic.com", true},
		{"evil.com", false},
		{"openai.com.evil.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			assert.Equal(t, tt.allowed, engine.IsHostAllowed(tt.host))
		})
	}
}

func TestEngine_AddAllowedHosts(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.openai.com"},
	})

	added := engine.AddAllowedHosts(" api.openai.com ", "api.anthropic.com", "", "api.anthropic.com")
	assert.Equal(t, []string{"api.anthropic.com"}, added)
	assert.Equal(t, []string{"api.openai.com", "api.anthropic.com"}, engine.AllowedHosts())
}

func TestEngine_RemoveAllowedHosts(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.openai.com", "api.anthropic.com", "api.openai.com"},
	})

	removed := engine.RemoveAllowedHosts(" api.openai.com ", "missing.example.com")
	assert.Equal(t, []string{"api.openai.com"}, removed)
	assert.Equal(t, []string{"api.anthropic.com"}, engine.AllowedHosts())
}

func TestEngine_RemoveLastAllowedHost_RemainsDenyAll(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.openai.com"},
	})

	require.True(t, engine.IsHostAllowed("api.openai.com"))
	require.False(t, engine.IsHostAllowed("evil.example"))

	removed := engine.RemoveAllowedHosts("api.openai.com")
	assert.Equal(t, []string{"api.openai.com"}, removed)
	assert.Empty(t, engine.AllowedHosts())

	// Removing the last allowed host must stay fail-closed (never flip to allow-all).
	assert.False(t, engine.IsHostAllowed("api.openai.com"))
	assert.False(t, engine.IsHostAllowed("evil.example"))
}

func TestEngine_DefaultDeny_EmptyAllowlistDeniesAll(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		DefaultDeny: true,
	})

	assert.False(t, engine.IsHostAllowed("example.com"))

	engine.AddAllowedHosts("api.anthropic.com")
	assert.True(t, engine.IsHostAllowed("api.anthropic.com"))
	assert.False(t, engine.IsHostAllowed("evil.example"))

	engine.RemoveAllowedHosts("api.anthropic.com")
	assert.False(t, engine.IsHostAllowed("api.anthropic.com"))
	assert.False(t, engine.IsHostAllowed("evil.example"))
}

func TestEngine_AddThenRemoveAllowedHost_RemainsDenyAll(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{})
	require.True(t, engine.IsHostAllowed("example.com"))

	engine.AddAllowedHosts("api.openai.com")
	assert.True(t, engine.IsHostAllowed("api.openai.com"))
	assert.False(t, engine.IsHostAllowed("example.com"))

	engine.RemoveAllowedHosts("api.openai.com")
	assert.False(t, engine.IsHostAllowed("api.openai.com"))
	assert.False(t, engine.IsHostAllowed("example.com"))
	assert.True(t, engine.HasAllowedHosts())
}

func TestEngine_WhitespaceOnlyAllowedHosts_DoesNotTripEnforcement(t *testing.T) {
	cfg := &api.NetworkConfig{
		AllowedHosts: []string{"   ", "", " . "},
	}
	orig := append([]string(nil), cfg.AllowedHosts...)
	engine := NewEngine(cfg)

	assert.False(t, engine.HasAllowedHosts())
	assert.Empty(t, engine.AllowedHosts())
	assert.True(t, engine.IsHostAllowed("example.com"))

	engine.AddAllowedHosts("api.openai.com")
	assert.True(t, engine.HasAllowedHosts())
	assert.Equal(t, orig, cfg.AllowedHosts, "caller NetworkConfig slice must not be mutated")
}

func TestEngine_IsHostAllowed_BlockPrivateIPs(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		BlockPrivateIPs: true,
	})

	tests := []struct {
		host    string
		allowed bool
	}{
		{"192.168.1.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"127.0.0.1", false},
		{"8.8.8.8", true},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			assert.Equal(t, tt.allowed, engine.IsHostAllowed(tt.host))
		})
	}
}

func TestEngine_IsHostAllowed_WithPort(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		AllowedHosts: []string{"api.example.com"},
	})

	assert.True(t, engine.IsHostAllowed("api.example.com:443"), "Should allow host with port")
}

func TestEngine_GetPlaceholder(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {Value: "sk-secret-123"},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")
	assert.NotEmpty(t, placeholder)
	assert.True(t, strings.HasPrefix(placeholder, "SANDBOX_SECRET_"), "Placeholder should have correct prefix")
}

func TestEngine_GetPlaceholders(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"KEY1": {Value: "val1"},
			"KEY2": {Value: "val2"},
		},
	})

	placeholders := engine.GetPlaceholders()
	assert.Len(t, placeholders, 2)
}

func TestEngine_OnRequest_SecretReplacement(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")

	req := &http.Request{
		Header: http.Header{
			"Authorization": []string{"Bearer " + placeholder},
		},
		URL: &url.URL{},
	}

	result, err := engine.OnRequest(req, "api.example.com")
	require.NoError(t, err)

	assert.Equal(t, "Bearer real-secret", result.Header.Get("Authorization"))
}

func TestEngine_OnRequest_SecretReplacementInBasicAuth(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")
	basic := base64.StdEncoding.EncodeToString([]byte("user:" + placeholder))

	req := &http.Request{
		Header: http.Header{
			"Authorization": []string{"Basic " + basic},
		},
		URL: &url.URL{},
	}

	result, err := engine.OnRequest(req, "api.example.com")
	require.NoError(t, err)

	auth := result.Header.Get("Authorization")
	require.True(t, strings.HasPrefix(auth, "Basic "))
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	require.NoError(t, err)
	assert.Equal(t, "user:real-secret", string(decoded))
}

func TestEngine_OnRequest_SecretReplacementInUnpaddedBasicAuth(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")
	basic := base64.RawStdEncoding.EncodeToString([]byte("user:" + placeholder))

	req := &http.Request{
		Header: http.Header{
			"Authorization": []string{"Basic " + basic},
		},
		URL: &url.URL{},
	}

	result, err := engine.OnRequest(req, "api.example.com")
	require.NoError(t, err)

	auth := result.Header.Get("Authorization")
	require.True(t, strings.HasPrefix(auth, "Basic "))
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	require.NoError(t, err)
	assert.Equal(t, "user:real-secret", string(decoded))
}

func TestEngine_OnRequest_SecretLeak(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")

	req := &http.Request{
		Header: http.Header{
			"Authorization": []string{"Bearer " + placeholder},
		},
		URL: &url.URL{},
	}

	_, err := engine.OnRequest(req, "evil.com")
	require.ErrorIs(t, err, api.ErrSecretLeak, "Should detect secret leak to unauthorized host")
}

func TestEngine_OnRequest_SecretLeakInBasicAuth(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")
	basic := base64.StdEncoding.EncodeToString([]byte("user:" + placeholder))

	req := &http.Request{
		Header: http.Header{
			"Authorization": []string{"Basic " + basic},
		},
		URL: &url.URL{},
	}

	_, err := engine.OnRequest(req, "evil.com")
	require.ErrorIs(t, err, api.ErrSecretLeak, "Should detect basic auth secret leak to unauthorized host")
}

func TestEngine_OnRequest_SecretLeakInUnpaddedBasicAuth(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")
	basic := base64.RawStdEncoding.EncodeToString([]byte("user:" + placeholder))

	req := &http.Request{
		Header: http.Header{
			"Authorization": []string{"Basic " + basic},
		},
		URL: &url.URL{},
	}

	_, err := engine.OnRequest(req, "evil.com")
	require.ErrorIs(t, err, api.ErrSecretLeak, "Should detect basic auth secret leak to unauthorized host")
}

func TestEngine_OnRequest_NoSecretForHost(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	req := &http.Request{
		Header: http.Header{
			"X-Custom": []string{"normal-value"},
		},
		URL: &url.URL{},
	}

	result, err := engine.OnRequest(req, "other.com")
	require.NoError(t, err)

	assert.Equal(t, "normal-value", result.Header.Get("X-Custom"), "Non-secret values should be unchanged")
}

func TestEngine_OnRequest_SecretInURL(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")

	req := &http.Request{
		Header: http.Header{},
		URL: &url.URL{
			RawQuery: "key=" + placeholder,
		},
	}

	result, err := engine.OnRequest(req, "api.example.com")
	require.NoError(t, err)

	assert.Contains(t, result.URL.RawQuery, "real-secret", "Secret should be replaced in URL")
}

func TestEngine_OnRequest_NoBodyReplacement(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{
		Secrets: map[string]api.Secret{
			"API_KEY": {
				Value: "real-secret",
				Hosts: []string{"api.example.com"},
			},
		},
	})

	placeholder := engine.GetPlaceholder("API_KEY")
	body := `{"key":"` + placeholder + `"}`

	req := &http.Request{
		Header: http.Header{},
		URL:    &url.URL{},
		Body:   io.NopCloser(strings.NewReader(body)),
	}

	result, err := engine.OnRequest(req, "api.example.com")
	require.NoError(t, err)

	got, _ := io.ReadAll(result.Body)
	assert.NotContains(t, string(got), "real-secret", "Secret should NOT be replaced in request body")
	assert.Contains(t, string(got), placeholder, "Placeholder should remain in request body")
}

func TestEngine_OnResponse(t *testing.T) {
	engine := NewEngine(&api.NetworkConfig{})

	resp := &http.Response{
		StatusCode: 200,
	}

	result, err := engine.OnResponse(resp, nil, "example.com")
	require.NoError(t, err)

	assert.Equal(t, resp, result, "Response should be unchanged")
}

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		pattern string
		str     string
		match   bool
	}{
		{"*", "anything", true},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", true}, // deep subdomains
		{"*.example.com", "example.com", false},
		{"api.example.com", "api.example.com", true},
		{"api.example.com", "other.example.com", false},
		{"prefix.*", "prefix.com", true},
		{"prefix.*", "other.com", false},
		// Middle wildcard patterns
		{"api-*.example.com", "api-v1.example.com", true},
		{"api-*.example.com", "api-prod.example.com", true},
		{"api-*.example.com", "other.example.com", false},
		{"*-prod.example.com", "api-prod.example.com", true},
		{"*-prod.example.com", "api-dev.example.com", false},
		// Multiple wildcards
		{"*.*.example.com", "a.b.example.com", true},
		{"api-*-*.example.com", "api-v1-prod.example.com", true},
		// Edge cases
		{"", "", true},
		{"test", "test", true},
		{"test", "other", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"_"+tt.str, func(t *testing.T) {
			assert.Equal(t, tt.match, matchGlob(tt.pattern, tt.str))
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		host    string
		private bool
	}{
		{"0.0.0.0", true},
		{"0.1.2.3", true},
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"100.64.0.1", true},
		{"100.100.100.200", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"127.0.0.1", true},
		{"169.254.1.1", true},
		{"169.254.169.254", true},
		{"224.0.0.1", true},
		{"240.0.0.1", true},
		{"::", true},
		{"::1", true},
		{"[::1]:443", true},
		{"fd00:ec2::254", true},
		{"fd00:42::42", true},
		{"fe80::1", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"::ffff:100.100.100.200", true},
		// IPv6 zone identifiers must always be blocked (never bypass netip.Prefix.Contains)
		{"::1%lo0", true},
		{"[::1%lo0]:80", true},
		{"fe80::1%en0", true},
		{"[fd00:ec2::254%ens5]:80", true},
		{"[2606:4700:4700::1111%en0]:443", true},
		// NAT64, 6to4, Teredo, SIIT, IPv4-compatible, benchmarking, special-use
		{"64:ff9b::a9fe:a9fe", true},
		{"64:ff9b::0a00:0001", true},
		{"64:ff9b:1::a9fe:a9fe", true},
		{"::169.254.169.254", true},
		{"::ffff:0:169.254.169.254", true},
		{"2002:a9fe:a9fe::1", true},
		{"2001:0000:4136:e378:8000:63bf:3fff:fdd2", true},
		{"100::1", true},
		{"2001:2::1", true},
		{"2001:db8::1", true},
		{"192.0.0.1", true},
		{"192.0.2.1", true},
		{"198.18.0.1", true},
		{"198.19.255.254", true},
		{"198.51.100.1", true},
		{"203.0.113.1", true},
		{"127.0.0.1.", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"172.32.0.1", false},
		{"100.128.0.1", false},
		{"2606:4700:4700::1111", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			assert.Equal(t, tt.private, isPrivateIP(tt.host))
		})
	}
}

func TestEngine_HostNormalizationAndWildcardLiteralIPRejection(t *testing.T) {
	cfg := &api.NetworkConfig{
		AllowedHosts:    []string{" *.GoogleAPIs.com. ", " api.openai.com "},
		BlockPrivateIPs: true,
	}
	origSlice := append([]string(nil), cfg.AllowedHosts...)
	engine := NewEngine(cfg)

	// Case-insensitive and trailing-dot matching
	assert.True(t, engine.IsHostAllowed("STORAGE.googleapis.com"))
	assert.True(t, engine.IsHostAllowed("storage.googleapis.com."))
	assert.True(t, engine.IsHostAllowed("API.OPENAI.COM:443"))
	assert.False(t, engine.IsHostAllowed(""))
	assert.False(t, engine.IsHostAllowed("."))

	// Wildcard "*" must not permit raw IP literals unless the IP itself is allowlisted.
	wildcardEngine := NewEngine(&api.NetworkConfig{
		AllowedHosts:    []string{"*"},
		BlockPrivateIPs: false,
	})
	assert.True(t, wildcardEngine.IsHostAllowed("anything.example.com"))
	assert.False(t, wildcardEngine.IsHostAllowed("1.1.1.1"))
	assert.False(t, wildcardEngine.IsHostAllowed("[2606:4700:4700::1111]:443"))

	explicitIPEngine := NewEngine(&api.NetworkConfig{
		AllowedHosts:    []string{"1.1.1.1", "2606:4700:4700::1111"},
		BlockPrivateIPs: true,
	})
	assert.True(t, explicitIPEngine.IsHostAllowed("1.1.1.1"))
	assert.True(t, explicitIPEngine.IsHostAllowed("[::ffff:1.1.1.1]:443"))
	assert.True(t, explicitIPEngine.IsHostAllowed("[2606:4700:4700:0::1111]:443"))

	// Mutating runtime allowlist must not mutate caller's config slice.
	engine.AddAllowedHosts("example.org")
	assert.Equal(t, origSlice, cfg.AllowedHosts)
}
