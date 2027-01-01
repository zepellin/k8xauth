package credwriter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestWriteUsesRequestedAPIVersion(t *testing.T) {
	expiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, tc := range map[string]struct{ execInfo, want string }{
		"no exec info":   {"", apiV1beta1},
		"no api version": {`{"kind":"ExecCredential"}`, apiV1beta1},
		"v1beta1":        {`{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","spec":{"interactive":false}}`, apiV1beta1},
		"v1":             {`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","spec":{"interactive":false}}`, apiV1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(execInfoEnv, tc.execInfo)
			var output bytes.Buffer
			if err := (&ExecCredentialWriter{}).Write(oauth2.Token{AccessToken: "token", Expiry: expiry}, &output); err != nil {
				t.Fatalf("Write() error = %v", err)
			}

			var got struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
				Status     struct {
					Token               string `json:"token"`
					ExpirationTimestamp string `json:"expirationTimestamp"`
				} `json:"status"`
			}
			if err := json.Unmarshal(output.Bytes(), &got); err != nil {
				t.Fatalf("output is not valid JSON: %v", err)
			}
			if got.APIVersion != tc.want || got.Kind != "ExecCredential" {
				t.Errorf("got %s %s, want %s ExecCredential", got.APIVersion, got.Kind, tc.want)
			}
			if got.Status.Token != "token" || got.Status.ExpirationTimestamp != "2030-01-02T03:04:05Z" {
				t.Errorf("unexpected status: %+v", got.Status)
			}
		})
	}
}

func TestWriteRejectsInvalidExecInfo(t *testing.T) {
	for name, tc := range map[string]struct{ execInfo, want string }{
		"unsupported api version": {`{"apiVersion":"client.authentication.k8s.io/v1alpha1","kind":"ExecCredential"}`, "is not supported"},
		"malformed":               {`{`, "cannot unmarshal"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(execInfoEnv, tc.execInfo)
			var output bytes.Buffer
			err := (&ExecCredentialWriter{}).Write(oauth2.Token{AccessToken: "token"}, &output)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
			if output.Len() != 0 {
				t.Fatalf("unexpected output: %q", output.String())
			}
		})
	}
}
