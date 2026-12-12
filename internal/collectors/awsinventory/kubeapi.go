package awsinventory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type kubeAPI struct {
	endpoint *url.URL
	client   *http.Client
	presign  *sts.PresignClient
}

func newKubeAPI(cfg aws.Config, id, endpoint, ca string) (*kubeAPI, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || id == "" {
		return nil, errors.New("invalid EKS endpoint or cluster ID")
	}
	cert, err := base64.StdEncoding.DecodeString(ca)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(cert) {
		return nil, errors.New("invalid EKS cluster CA")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	client := &http.Client{Transport: transport, Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// The cluster verifier replays the GET against regional STS. Custom SDK
	// endpoints may serve local API calls but are not valid token audiences.
	stsClient := sts.NewFromConfig(cfg, func(o *sts.Options) {
		o.BaseEndpoint = nil
		o.APIOptions = append(o.APIOptions, smithyhttp.SetHeaderValue("x-k8s-aws-id", id), smithyhttp.SetHeaderValue("X-Amz-Expires", "60"))
	})
	presign := sts.NewPresignClient(stsClient)
	return &kubeAPI{endpoint: u, client: client, presign: presign}, nil
}

func listKube[T any](ctx context.Context, api *kubeAPI, resource string, query url.Values) ([]T, error) {
	if query == nil {
		query = url.Values{}
	}
	query.Set("limit", "100")
	var items []T
	seen := map[string]bool{}
	for {
		u := api.endpoint.JoinPath(resource)
		u.RawQuery = query.Encode()
		var page struct {
			Metadata struct{ Continue string }
			Items    []T
		}
		if err := api.get(ctx, u.String(), &page); err != nil {
			return items, err
		}
		if page.Items == nil {
			return items, errors.New("missing Kubernetes list items")
		}
		items = append(items, page.Items...)
		token := page.Metadata.Continue
		if token == "" {
			return items, nil
		}
		if seen[token] {
			return items, errors.New("repeated Kubernetes cursor")
		}
		seen[token] = true
		query.Set("continue", token)
	}
}

func (api *kubeAPI) get(ctx context.Context, endpoint string, out any) error {
	signed, err := api.presign.PresignGetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return errors.New("cannot sign Kubernetes request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer k8s-aws-v1."+base64.RawURLEncoding.EncodeToString([]byte(signed.URL)))
	req.Header.Set("Accept", "application/json")
	res, err := api.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("Kubernetes list request failed")
	}
	const maxPage = 32 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxPage+1))
	if err != nil || len(data) > maxPage {
		return errors.New("Kubernetes response incomplete or too large")
	}
	return json.Unmarshal(data, out)
}
