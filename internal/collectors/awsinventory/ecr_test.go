package awsinventory

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

func TestECRRegistryCredentials(t *testing.T) {
	host := "123456789012.dkr.ecr.eu-west-1.amazonaws.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".GetAuthorizationToken") || !strings.Contains(r.Header.Get("Authorization"), "/eu-west-1/ecr/aws4_request") {
			t.Error("unexpected ECR operation or signing region")
		}
		fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q}]}`, base64.StdEncoding.EncodeToString([]byte("AWS:registry-password")))
	}))
	defer server.Close()
	cfg := aws.Config{Region: "us-east-1", BaseEndpoint: aws.String(server.URL), Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "fixture-secret"}, nil
	})}
	keys := ecrKeys{cfg: cfg, host: host, region: "eu-west-1"}
	ref, err := name.NewRepository(host + "/app")
	if err != nil {
		t.Fatal(err)
	}
	auth, err := keys.ResolveContext(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := auth.Authorization()
	if err != nil || creds.Username != "AWS" || creds.Password != "registry-password" {
		t.Fatal("missing ECR credential")
	}
	other, _ := name.NewRepository("example.org/app")
	if auth, err := keys.ResolveContext(t.Context(), other); err != nil || auth != authn.Anonymous {
		t.Fatal("ECR credential crossed registry boundary")
	}
}
