package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const (
	defaultMetadataURL = "http://metadata.google.internal"
	// audienceHeader is the signed header the broker's AWS verifier requires (internal/agentid).
	audienceHeader = "X-Ibroker-Audience"
	maxTokenBytes  = 16 << 10
)

// GCPTokenSource asks the metadata server for an ID token of the attached service account whose
// audience is the broker URL. An empty metadataURL means the real metadata server.
func GCPTokenSource(client *http.Client, metadataURL, audience string) TokenSource {
	if metadataURL == "" {
		metadataURL = defaultMetadataURL
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return func(ctx context.Context) (string, error) {
		u := strings.TrimRight(metadataURL, "/") + "/computeMetadata/v1/instance/service-accounts/default/identity?format=full&audience=" + url.QueryEscape(audience)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata-Flavor", "Google")
		return readToken(client, req, func(b []byte) (string, error) { return string(bytes.TrimSpace(b)), nil })
	}
}

// AWSTokenSource presigns sts:GetCallerIdentity with the default credentials and signs the
// X-Ibroker-Audience header, so the proof works only against the broker at audience. The token
// is base64 of JSON {"url", "method", "headers"}.
func AWSTokenSource(cfg aws.Config, audience string) TokenSource {
	pc := sts.NewPresignClient(sts.NewFromConfig(cfg))
	return func(ctx context.Context) (string, error) {
		out, err := pc.PresignGetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}, func(o *sts.PresignOptions) {
			o.ClientOptions = append(o.ClientOptions, func(so *sts.Options) {
				so.APIOptions = append(so.APIOptions, signHeader(audienceHeader, audience))
			})
		})
		if err != nil {
			return "", fmt.Errorf("presign GetCallerIdentity: %w", err)
		}
		headers := make(map[string]string, len(out.SignedHeader)+1)
		for k, v := range out.SignedHeader {
			if len(v) > 0 {
				headers[k] = v[0]
			}
		}
		raw, err := json.Marshal(struct {
			URL     string            `json:"url"`
			Method  string            `json:"method"`
			Headers map[string]string `json:"headers"`
		}{out.URL, out.Method, headers})
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(raw), nil
	}
}

// signHeader adds a header before the signing step, so the presigner lists it in SignedHeaders.
func signHeader(name, value string) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Build.Add(middleware.BuildMiddlewareFunc("IbrokerAudience",
			func(ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler) (middleware.BuildOutput, middleware.Metadata, error) {
				req, ok := in.Request.(*smithyhttp.Request)
				if !ok {
					return middleware.BuildOutput{}, middleware.Metadata{}, errors.New("unexpected request type")
				}
				req.Header.Set(name, value)
				return next.HandleBuild(ctx, in)
			}), middleware.After)
	}
}

// LocalTokenSource asks the fake OIDC issuer's sign endpoint for a token over claims. It exists
// for cloud local; iat, nbf and exp are added unless claims set them.
func LocalTokenSource(client *http.Client, signURL string, claims map[string]any, now func() time.Time) TokenSource {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	return func(ctx context.Context) (string, error) {
		c := map[string]any{"iat": now().Unix(), "nbf": now().Unix(), "exp": now().Add(5 * time.Minute).Unix()}
		for k, v := range claims {
			c[k] = v
		}
		body, err := json.Marshal(map[string]any{"claims": c})
		if err != nil {
			return "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, signURL, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		return readToken(client, req, func(b []byte) (string, error) {
			var out struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(b, &out); err != nil || out.Token == "" {
				return "", errors.New("sign endpoint returned no token")
			}
			return out.Token, nil
		})
	}
}

func readToken(client *http.Client, req *http.Request, parse func([]byte) (string, error)) (string, error) {
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("token endpoint unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenBytes))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint answered %d", resp.StatusCode)
	}
	tok, err := parse(b)
	if err != nil || tok == "" {
		return "", errors.New("no token")
	}
	return tok, nil
}
