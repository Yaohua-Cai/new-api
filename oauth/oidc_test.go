package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOIDCProvider_GetName(t *testing.T) {
	settings := system_setting.GetOIDCSettings()
	originalDisplayName := settings.DisplayName
	defer func() { settings.DisplayName = originalDisplayName }()

	p := &OIDCProvider{}

	settings.DisplayName = ""
	assert.Equal(t, "OIDC", p.GetName())

	settings.DisplayName = "  Acme SSO  "
	assert.Equal(t, "Acme SSO", p.GetName())
}

// newCallbackContext builds the /oauth/{slug} callback request context so
// ExchangeToken can read code/state from the query string.
func newCallbackContext(state string) *gin.Context {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/oauth/yudao?code=test-code&state="+state, nil)
	return c
}

// TestGenericOAuthProvider_ExchangeToken_Envelope covers IdPs (e.g. yudao)
// that wrap the token payload in a CommonResult envelope: a wrapped success
// must still exchange, the callback state must be forwarded to the token
// endpoint, and a wrapped business error must surface its msg.
func TestGenericOAuthProvider_ExchangeToken_Envelope(t *testing.T) {
	var gotState, gotGrant, gotTenant string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		gotState = r.Form.Get("state")
		gotGrant = r.Form.Get("grant_type")
		gotTenant = r.Header.Get("tenant-id")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"","data":{"access_token":"env-token","token_type":"Bearer","expires_in":3600,"scope":"user.read"}}`))
	}))
	defer server.Close()

	originalAddress := system_setting.ServerAddress
	defer func() { system_setting.ServerAddress = originalAddress }()
	system_setting.ServerAddress = "https://new-api.example.com"

	p := &GenericOAuthProvider{config: &model.CustomOAuthProvider{
		Name:          "Yudao",
		Slug:          "yudao",
		TokenEndpoint: server.URL,
		AuthStyle:     AuthStyleInParams,
		ClientId:      "cid",
		ClientSecret:  "secret",
		TenantID:      "1",
	}}

	token, err := p.ExchangeToken(context.Background(), "test-code", newCallbackContext("flow-123"))
	require.NoError(t, err)
	assert.Equal(t, "env-token", token.AccessToken)
	assert.Equal(t, "Bearer", token.TokenType)
	assert.Equal(t, 3600, token.ExpiresIn)
	assert.Equal(t, "user.read", token.Scope)
	assert.Equal(t, "flow-123", gotState, "callback state must be forwarded to the token endpoint")
	assert.Equal(t, "authorization_code", gotGrant)
	assert.Equal(t, "1", gotTenant, "configured tenant-id header must be sent to the token endpoint")
}

// TestGenericOAuthProvider_ExchangeToken_EnvelopeError asserts a wrapped
// business error (code != 0) surfaces the IdP msg instead of
// "empty access token".
func TestGenericOAuthProvider_ExchangeToken_EnvelopeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":400,"msg":"授权码无效","data":null}`))
	}))
	defer server.Close()

	p := &GenericOAuthProvider{config: &model.CustomOAuthProvider{
		Name:          "Yudao",
		Slug:          "yudao",
		TokenEndpoint: server.URL,
		AuthStyle:     AuthStyleInParams,
	}}

	_, err := p.ExchangeToken(context.Background(), "bad-code", newCallbackContext("flow-123"))
	require.Error(t, err)
	oauthErr, ok := err.(*OAuthError)
	require.True(t, ok, "expected *OAuthError, got %T", err)
	assert.Equal(t, "授权码无效", oauthErr.RawError)
}

// TestGenericOAuthProvider_ExchangeToken_Flat keeps the plain unwrapped
// OAuth2 response path (GitHub-style) working after the envelope fallback.
func TestGenericOAuthProvider_ExchangeToken_Flat(t *testing.T) {
	var gotTenant string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTenant = r.Header.Get("tenant-id")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"flat-token","token_type":"Bearer","expires_in":7200}`))
	}))
	defer server.Close()

	p := &GenericOAuthProvider{config: &model.CustomOAuthProvider{
		Name:          "Flat",
		Slug:          "flat",
		TokenEndpoint: server.URL,
		AuthStyle:     AuthStyleInParams,
	}}

	token, err := p.ExchangeToken(context.Background(), "test-code", newCallbackContext(""))
	require.NoError(t, err)
	assert.Equal(t, "flat-token", token.AccessToken)
	assert.Equal(t, 7200, token.ExpiresIn)
	assert.Empty(t, gotTenant, "no tenant-id header when tenant_id is not configured")
}
