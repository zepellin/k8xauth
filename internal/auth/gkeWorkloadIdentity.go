package auth

import (
	"context"
	"k8xauth/internal/logger"
	"time"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"
)

const (
	GCP_TOKEN_AUDIENCE = "gcp"
)

// gcpMetadataTimeout bounds the metadata server lookups used to build the session identifier.
var gcpMetadataTimeout = 5 * time.Second

// gcpInstanceMetadata returns the project ID and hostname from the GCP metadata server, empty when unavailable.
// They only label the session, so a slow or missing metadata server (e.g. when GOOGLE_APPLICATION_CREDENTIALS
// is used outside of Google Cloud) must not fail or hold up the authentication.
func gcpInstanceMetadata(ctx context.Context) (projectId, hostname string) {
	ctx, cancel := context.WithTimeout(ctx, gcpMetadataTimeout)
	defer cancel()

	projectId, err := metadata.ProjectIDWithContext(ctx)
	if err != nil {
		logger.Log.Debug("Couldn't fetch ProjectId from GCP metadata server", "error", err)
	}

	hostname, err = metadata.HostnameWithContext(ctx)
	if err != nil {
		logger.Log.Debug("Couldn't fetch Hostname from GCP metadata server", "error", err)
	}
	return projectId, hostname
}

func gcpSessionIdentifier(projectId, hostname string) string {
	if projectId == "" && hostname == "" {
		return "k8xauth-gke"
	}
	return normalizeSessionIdentifier(projectId + "-" + hostname)
}

// gcpGKETokenSource returns an OAuth2 token source for authenticating with GCP GKE.
// It fetches the GCP default credentials from the environment and uses them to obtain an identity token.
func gcpGKETokenSource(ctx context.Context, audience string) (oauth2.TokenSource, error) {
	credentials, err := google.FindDefaultCredentials(ctx)
	if err != nil {
		logger.Log.Debug("Couldn't fetch GCP default credentials from environment")
		return nil, err
	}

	if audience == "" {
		audience = GCP_TOKEN_AUDIENCE
	}

	ts, err := idtoken.NewTokenSource(ctx, audience, option.WithCredentials(credentials))
	if err != nil {
		logger.Log.Debug("Couldn't fetch GCP identity token")
		return nil, err
	}
	return ts, nil
}

func gkeWorkloadIdentityAuth(ctx context.Context, audience string) (*clientAuth, error) {
	gcpTokenSource, err := gcpGKETokenSource(ctx, audience)
	if gcpTokenSource != nil && err == nil {
		identityToken, err := gcpTokenSource.Token()
		if err != nil {
			logger.Log.Debug("Couldn't fetch identity token from GCP metadata server", "error", err)
			return nil, err
		}

		clientAuth := clientAuth{
			platform:               "gcp",
			sessionIdentifier:      gcpSessionIdentifier(gcpInstanceMetadata(ctx)),
			tokenSource:            &gcpTokenSource,
			identityTokenRetriever: identityTokenRetriever{token: []byte(identityToken.AccessToken)},
		}
		return &clientAuth, nil
	}
	return nil, err
}
