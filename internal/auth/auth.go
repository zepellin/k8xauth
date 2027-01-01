package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"k8xauth/internal/logger"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// jwtSignatureAlgorithms lists the asymmetric signing algorithms accepted when
// parsing JWTs from AWS identity token files. Signature verification is not
// performed (UnsafeClaimsWithoutVerification), but go-jose/v4 requires the
// algorithm set to be non-empty at parse time.
var jwtSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
}

// authTypes lists the supported values of Options.AuthType.
var authTypes = []string{"gke", "eks", "aks", "kubernetes", "all"}

var invalidSessionIdentifierChars = regexp.MustCompile(`[^A-Za-z0-9_+=,.@-]`)

type identityTokenRetriever struct {
	token []byte
}

type clientAuth struct {
	// platform represents the name of the platform.
	// It can be "aws" or "gcp" or "azure" or "kubernetes"
	platform string

	// sessionIdentifier represents the unique identifier for a session.
	sessionIdentifier string

	// tokenSource represents the source of the OAuth2 token used for authentication.
	tokenSource *oauth2.TokenSource

	// identityTokenRetriever is an interface that defines the method for retrieving an identity token.
	// It is used for AWS EKS IRSA authentication.
	identityTokenRetriever identityTokenRetriever

	// hasDirectCredentials indicates that this auth source provides AWS credentials directly
	// (e.g., EKS Pod Identity) rather than requiring web identity token exchange.
	hasDirectCredentials bool
}

// New creates a new clientAuth object based on the provided authSourceType.
// It returns the clientAuth object and an error, if any. When no source succeeds, the error
// includes the reason each of the tried sources failed.
func New(ctx context.Context, options *Options) (*clientAuth, error) {
	if !slices.Contains(authTypes, options.AuthType) {
		return nil, fmt.Errorf("unknown authentication source %q, must be one of: %s", options.AuthType, strings.Join(authTypes, ", "))
	}

	var errs []error

	if options.AuthType == "gke" || options.AuthType == "all" {
		logger.Log.Debug("Source Authentication - Trying GKE Workload Identity")
		clientAuth, err := gkeWorkloadIdentityAuth(ctx, options.Audience)
		if clientAuth != nil && err == nil {
			logger.Log.Debug("Source Authentication - Successfully retrieved GKE Workload Identity token")
			return clientAuth, nil
		}
		errs = append(errs, fmt.Errorf("GKE Workload Identity: %w", err))
	}

	if options.AuthType == "eks" || options.AuthType == "all" {
		// Try Pod Identity first (newer method)
		logger.Log.Debug("Source Authentication - Trying EKS Pod Identity")
		clientAuth, err := eksPodIdentityAuth(ctx)
		if clientAuth != nil && err == nil {
			logger.Log.Debug("Source Authentication - Successfully authenticated via EKS Pod Identity")
			return clientAuth, nil
		}
		errs = append(errs, fmt.Errorf("EKS Pod Identity: %w", err))

		// Fall back to IRSA
		logger.Log.Debug("Source Authentication - Trying EKS IRSA")
		clientAuth, err = eksIRSAAuth(ctx)
		if clientAuth != nil && err == nil {
			logger.Log.Debug("Source Authentication - Successfully retrieved EKS IRSA token")
			return clientAuth, nil
		}
		errs = append(errs, fmt.Errorf("EKS IRSA: %w", err))
	}

	if options.AuthType == "aks" || options.AuthType == "all" {
		logger.Log.Debug("Source Authentication - Trying AKS Workload Identity")
		clientAuth, err := aksWorkloadIdentityAuth(ctx, options.Audience)
		if clientAuth != nil && err == nil {
			logger.Log.Debug("Source Authentication - Successfully retrieved AKS Workload Identity token")
			return clientAuth, nil
		}
		errs = append(errs, fmt.Errorf("AKS Workload Identity: %w", err))
	}

	// Kubernetes service account token is only used when explicitly selected, as the default token is present
	// in most pods and would otherwise mask misconfiguration of the cloud provider sources above.
	if options.AuthType == "kubernetes" {
		logger.Log.Debug("Source Authentication - Trying Kubernetes service account token")
		clientAuth, err := kubernetesServiceAccountAuth(ctx, options.TokenFile, options.Audience)
		if err != nil {
			// No other source follows, so return the actual error to help fix the token path or projection.
			return nil, fmt.Errorf("kubernetes service account token source: %w", err)
		}
		logger.Log.Debug("Source Authentication - Successfully retrieved Kubernetes service account token")
		return clientAuth, nil
	}

	return nil, fmt.Errorf("no valid authentication source found: %w", errors.Join(errs...))
}

// normalizeSessionIdentifier makes a session identifier usable as an AWS STS role session name: characters STS
// doesn't accept (anything but alphanumerics and _+=,.@-) are replaced with "-", identifiers shorter than the
// required 2 characters (e.g. a one-character pod name) are prefixed, and the result is truncated to 32 characters.
func normalizeSessionIdentifier(sessionIdentifier string) string {
	sessionIdentifier = invalidSessionIdentifierChars.ReplaceAllString(sessionIdentifier, "-")
	if len(sessionIdentifier) < 2 {
		sessionIdentifier = "k8xauth-" + sessionIdentifier
	}
	return sessionIdentifier[:min(len(sessionIdentifier), 32)]
}

// IdentityTokenRetriever returns the identity token retriever for the client authentication.
// It retrieves the identity token used for authentication.
func (ca *clientAuth) IdentityTokenRetriever() (identityTokenRetriever, error) {
	return ca.identityTokenRetriever, nil
}

// GetSessionIdentifier returns the session identifier associated with the client authentication.
// It retrieves the session identifier from the clientAuth struct.
// The session identifier is a string that uniquely identifies the session.
// If there is no session identifier available, it returns an empty string.
func (ac *clientAuth) GetSessionIdentifier() (string, error) {
	return ac.sessionIdentifier, nil
}

// HasDirectCredentials returns true if this auth source provides AWS credentials
// directly (e.g., EKS Pod Identity) rather than requiring web identity token exchange.
func (ac *clientAuth) HasDirectCredentials() bool {
	return ac.hasDirectCredentials
}

// GetPlatform returns the platform associated with the clientAuth instance.
// Possible values are "aws" or "gcp" or "azure" or "kubernetes"
// It retrieves the platform value stored in the ac.platform field.
// The platform represents the platform on which the client is authenticated.
// It returns the platform value as a string and an error if any.
func (ac *clientAuth) GetPlatform() (string, error) {
	return ac.platform, nil
}

// GetIdentityToken retrieves the identity token.
// It returns the identity token as a byte slice and any error encountered.
func (i identityTokenRetriever) GetIdentityToken() ([]byte, error) {
	return i.token, nil
}

// Token returns the OAuth2 token for the client authentication.
// It retrieves the token from the underlying token source.
func (ac *clientAuth) Token() (*oauth2.Token, error) {
	if ac.tokenSource == nil {
		return nil, errors.New("no token source available (auth source provides direct credentials, not tokens)")
	}
	token, err := (*ac.tokenSource).Token()
	if err != nil {
		return nil, err
	}
	return token, nil
}

func (ac *clientAuth) PrettyPrintJWTToken(w io.Writer) error {
	if ac.tokenSource == nil {
		return errors.New("no token source available for pretty printing")
	}
	tk, err := (*ac.tokenSource).Token()
	if err != nil {
		return fmt.Errorf("error retrieving token: %w", err)
	}
	token := tk.AccessToken

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("error decoding token: JWT must have three parts")
	}

	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("error decoding token: " + err.Error())
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("error decoding token: " + err.Error())
	}

	m := make(map[string]json.RawMessage)
	m["header"] = header
	m["payload"] = payload
	m["signature"] = []byte(`"` + parts[2] + `"`)

	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return errors.New("error marshaling token data")
	}

	_, err = fmt.Fprintln(w, string(b))
	if err != nil {
		return errors.New("error writing token data: " + err.Error())
	}

	return nil
}
