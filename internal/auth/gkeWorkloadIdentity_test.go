package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGCPSessionIdentifier(t *testing.T) {
	for name, tc := range map[string]struct{ projectID, hostname, want string }{
		"truncated":             {"my-project", "gke-cluster-node-pool-1.c.my-project.internal", "my-project-gke-cluster-node-pool"},
		"domain-scoped project": {"example.com:proj", "node", "example.com-proj-node"},
		"project only":          {"my-project", "", "my-project-"},
		"no metadata":           {"", "", "k8xauth-gke"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := gcpSessionIdentifier(tc.projectID, tc.hostname); got != tc.want {
				t.Fatalf("gcpSessionIdentifier() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGCPInstanceMetadataDoesNotWaitForUnresponsiveServer(t *testing.T) {
	defer func(timeout time.Duration) { gcpMetadataTimeout = timeout }(gcpMetadataTimeout)
	gcpMetadataTimeout = 100 * time.Millisecond

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer server.Close()
	defer close(release) // closing the server waits for the handlers
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(server.URL, "http://"))

	start := time.Now()
	if projectID, hostname := gcpInstanceMetadata(t.Context()); projectID != "" || hostname != "" {
		t.Fatalf("gcpInstanceMetadata() = %q, %q, want empty values", projectID, hostname)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("gcpInstanceMetadata() took %v", elapsed)
	}
}
