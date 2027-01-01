package eks

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestBuildEKSTokenFromWebIdentity runs the web identity flow against a fake STS endpoint and checks the presigned
// GetCallerIdentity URL in the token against what the EKS token webhook (aws-iam-authenticator) expects.
func TestBuildEKSTokenFromWebIdentity(t *testing.T) {
	var form url.Values
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("failed to parse STS request: %v", err)
		}
		form = r.PostForm
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>AKIDEXAMPLE</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>session-token</SessionToken><Expiration>%s</Expiration>
</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
	}))
	defer sts.Close()

	t.Setenv("AWS_ENDPOINT_URL_STS", sts.URL)
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")

	source := &mockAuthSource{sessionID: "my-session", identityToken: []byte("source-token")}
	token, err := buildEKSToken(t.Context(), source, "arn:aws:iam::123456789012:role/role", "my-cluster", "eu-west-1")
	if err != nil {
		t.Fatalf("buildEKSToken() error = %v", err)
	}

	for param, want := range map[string]string{
		"Action":           "AssumeRoleWithWebIdentity",
		"RoleArn":          "arn:aws:iam::123456789012:role/role",
		"RoleSessionName":  "my-session",
		"WebIdentityToken": "source-token",
	} {
		if got := form.Get(param); got != want {
			t.Errorf("STS request %s = %q, want %q", param, got, want)
		}
	}

	if ttl := time.Until(token.Expiry); ttl < 13*time.Minute || ttl > 14*time.Minute {
		t.Errorf("token expires in %v, want just under the 15 minute validity of the presigned URL", ttl)
	}

	encoded, ok := strings.CutPrefix(token.AccessToken, "k8s-aws-v1.")
	if !ok {
		t.Fatalf("token %q doesn't have the EKS prefix", token.AccessToken)
	}
	rawURL, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("failed to decode token: %v", err)
	}
	presigned, err := url.Parse(string(rawURL))
	if err != nil {
		t.Fatalf("failed to parse presigned URL: %v", err)
	}
	query := presigned.Query()
	if got := query.Get("Action"); got != "GetCallerIdentity" {
		t.Errorf("Action = %q, want GetCallerIdentity", got)
	}
	if got := query.Get("X-Amz-Expires"); got != "60" {
		t.Errorf("X-Amz-Expires = %q, want 60", got)
	}
	if got := query.Get("X-Amz-Credential"); !strings.HasPrefix(got, "AKIDEXAMPLE/") || !strings.Contains(got, "/eu-west-1/sts/") {
		t.Errorf("unexpected X-Amz-Credential: %q", got)
	}
	if signed := strings.Split(query.Get("X-Amz-SignedHeaders"), ";"); !slices.Contains(signed, "x-k8s-aws-id") {
		t.Errorf("cluster name header is not signed: %v", signed)
	}
}
