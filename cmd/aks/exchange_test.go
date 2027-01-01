package aks

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"golang.org/x/oauth2"
)

const testTenantID = "12345678-1234-1234-1234-123456789abc"

// fakeEntra serves the Entra ID OIDC discovery and token endpoints in memory and records the token request.
type fakeEntra struct {
	tokenStatus int
	tokenBody   string
	tokenForm   url.Values
}

func (f *fakeEntra) Do(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/json")
	authority := "https://" + req.URL.Host + "/" + testTenantID
	switch {
	case strings.HasSuffix(req.URL.Path, "/.well-known/openid-configuration"):
		_, _ = io.WriteString(rec, `{"issuer":"`+authority+`/v2.0","authorization_endpoint":"`+authority+`/oauth2/v2.0/authorize","token_endpoint":"`+authority+`/oauth2/v2.0/token"}`)
	case strings.HasSuffix(req.URL.Path, "/oauth2/v2.0/token"):
		if err := req.ParseForm(); err != nil {
			return nil, err
		}
		f.tokenForm = req.PostForm
		rec.WriteHeader(f.tokenStatus)
		_, _ = io.WriteString(rec, f.tokenBody)
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
	res := rec.Result()
	res.Request = req
	return res, nil
}

func TestExchangeAzureToken(t *testing.T) {
	entra := &fakeEntra{tokenStatus: http.StatusOK, tokenBody: `{"token_type":"Bearer","expires_in":3600,"access_token":"azure-token"}`}

	token, err := exchangeAzureToken(t.Context(), &oauth2.Token{AccessToken: "source-token"}, "client", testTenantID, "server", azcore.ClientOptions{Transport: entra})
	if err != nil {
		t.Fatalf("exchangeAzureToken() error = %v", err)
	}
	if token.AccessToken != "azure-token" {
		t.Fatalf("unexpected access token: %q", token.AccessToken)
	}
	if ttl := time.Until(token.Expiry); ttl < 50*time.Minute || ttl > time.Hour {
		t.Fatalf("unexpected expiry: %v", token.Expiry)
	}
	for param, want := range map[string]string{
		"client_id":             "client",
		"client_assertion":      "source-token",
		"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
		"grant_type":            "client_credentials",
	} {
		if got := entra.tokenForm.Get(param); got != want {
			t.Errorf("token request %s = %q, want %q", param, got, want)
		}
	}
	if scope := strings.Fields(entra.tokenForm.Get("scope")); !slices.Contains(scope, "server/.default") {
		t.Errorf("unexpected token request scope: %v", scope)
	}
}

func TestExchangeAzureTokenReturnsEntraError(t *testing.T) {
	entra := &fakeEntra{tokenStatus: http.StatusUnauthorized, tokenBody: `{"error":"invalid_client","error_description":"AADSTS700213: no matching federated identity record"}`}

	_, err := exchangeAzureToken(t.Context(), &oauth2.Token{AccessToken: "source-token"}, "client", testTenantID, "server", azcore.ClientOptions{Transport: entra})
	if err == nil || !strings.Contains(err.Error(), "AADSTS700213") {
		t.Fatalf("expected the Entra error, got %v", err)
	}
}
