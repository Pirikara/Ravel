package integration_test

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Pirikara/Ravel/internal/model"
	"github.com/Pirikara/Ravel/internal/sbomschema"
)

func isolatedAWS(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "AWS_") {
			t.Setenv(key, "")
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("DOCKER_CONFIG", dir)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	return dir
}

func TestAWSDefaultTaskRole(t *testing.T) {
	isolatedAWS(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/credentials" {
			fmt.Fprint(w, `{"AccessKeyId":"TASKROLE","SecretAccessKey":"fixture","Token":"task-token","Expiration":"2099-01-01T00:00:00Z"}`)
			return
		}
		if !strings.Contains(r.Header.Get("Authorization"), "Credential=TASKROLE/") || r.Header.Get("X-Amz-Security-Token") != "task-token" {
			t.Error("request did not use task credentials")
			w.WriteHeader(403)
			return
		}
		if r.PostFormValue("Action") == "GetCallerIdentity" {
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/task/test</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			return
		}
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".ListClusters") {
			fmt.Fprint(w, `{"clusterArns":[]}`)
			return
		}
		t.Error("unexpected task role API call")
		w.WriteHeader(404)
	}))
	defer api.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", api.URL+"/credentials")
	t.Setenv("AWS_ENDPOINT_URL", api.URL)
	out := qualityCLI(t, 0, "aws", "--region", "us-east-1", "--allow-network", "--max-requests", "0", "--services", "ecs", "--format", "ravel-json", "--strict")
	if !strings.Contains(string(out), "aws://123456789012/us-east-1") {
		t.Fatal("missing account identity")
	}
}

// Run the binary with an empty executable search path. AWS, Kubernetes and
// the OCI registry speak their wire protocols over loopback.
func TestAWSDeploymentSBOM(t *testing.T) {
	host, images := kubernetesImages(t)
	dir := isolatedAWS(t)
	if err := os.WriteFile(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"), []byte("[base]\naws_access_key_id=BASE\naws_secret_access_key=fixture-base\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte("[profile inventory]\nrole_arn=arn:aws:iam::123456789012:role/test\nsource_profile=base\n"), 0600); err != nil {
		t.Fatal(err)
	}

	image := images["web:2"]
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer k8s-aws-v1."
		value := r.Header.Get("Authorization")
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
		signed, parseErr := url.Parse(string(raw))
		if !strings.HasPrefix(value, prefix) || err != nil || parseErr != nil {
			t.Error("missing EKS bearer token")
			w.WriteHeader(403)
			return
		}
		q := signed.Query()
		if signed.Scheme != "https" || signed.Host != "sts.us-east-1.amazonaws.com" || q.Get("Action") != "GetCallerIdentity" || q.Get("X-Amz-Expires") != "60" || q.Get("X-Amz-SignedHeaders") != "host;x-k8s-aws-id" || !strings.HasPrefix(q.Get("X-Amz-Credential"), "ASSUMED/") || q.Get("X-Amz-Security-Token") != "fixture-session" {
			t.Error("unexpected EKS presign parameters")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pods":
			if r.URL.Query().Get("fieldSelector") != "status.phase=Running" {
				t.Error("missing pod phase selector")
			}
			if r.URL.Query().Get("continue") == "" {
				fmt.Fprint(w, `{"metadata":{"continue":"next"},"items":[]}`)
				return
			}
			fmt.Fprintf(w, `{"items":[{"metadata":{"name":"pod","namespace":"ns","uid":"pod-id","ownerReferences":[{"kind":"ReplicaSet","name":"rs","uid":"rs-id","controller":true}]},"spec":{"containers":[{"name":"eks-web"}],"initContainers":[{"name":"waiting"}]},"status":{"containerStatuses":[{"name":"eks-web","imageID":%q}]}}]}`, image)
		case "/apis/apps/v1/replicasets":
			fmt.Fprint(w, `{"items":[{"metadata":{"uid":"rs-id","ownerReferences":[{"kind":"Deployment","name":"web","uid":"deploy-id","controller":true}]}}]}`)
		default:
			t.Errorf("unexpected kube resource %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer kube.Close()
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}))
	const arn = "arn:aws:lambda:us-east-1:123456789012:function:"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		form, _ := url.ParseQuery(string(body))
		auth := r.Header.Get("Authorization")
		if form.Get("Action") == "AssumeRole" {
			if !strings.Contains(auth, "Credential=BASE/") || form.Get("RoleArn") != "arn:aws:iam::123456789012:role/test" {
				t.Error("incorrect source profile")
			}
			fmt.Fprint(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASSUMED</AccessKeyId><SecretAccessKey>test-assumed</SecretAccessKey><SessionToken>fixture-session</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
			return
		}
		if !strings.Contains(auth, "Credential=ASSUMED/") || r.Header.Get("X-Amz-Security-Token") != "fixture-session" {
			t.Error("AWS call did not use assumed role")
			w.WriteHeader(403)
			return
		}
		target := r.Header.Get("X-Amz-Target")
		switch {
		case form.Get("Action") == "GetCallerIdentity":
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/test/run</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case form.Get("Action") == "DescribeInstances":
			fmt.Fprint(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-a</instanceId></item><item><instanceId>i-b</instanceId></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
		case strings.HasSuffix(target, ".ListClusters"):
			fmt.Fprint(w, `{"clusterArns":["cluster-a"]}`)
		case strings.HasSuffix(target, ".ListTasks"):
			var req struct{ NextToken, DesiredStatus string }
			if err := json.Unmarshal(body, &req); err != nil || req.DesiredStatus != "RUNNING" {
				t.Error("unexpected ECS task filter")
			}
			switch req.NextToken {
			case "":
				fmt.Fprint(w, `{"taskArns":[],"nextToken":"more-tasks"}`)
			case "more-tasks":
				fmt.Fprint(w, `{"taskArns":["task-a","task-b"]}`)
			default:
				t.Error("unexpected ECS pagination token")
				w.WriteHeader(400)
			}
		case strings.HasSuffix(target, ".DescribeTasks"):
			fmt.Fprintf(w, `{"tasks":[{"taskArn":"task-a","group":"service:svc","lastStatus":"RUNNING","containers":[{"name":"ecs-web","image":%q,"imageDigest":%q}]}]}`, host+"/web:latest", strings.Split(image, "@")[1])
		case strings.HasSuffix(target, ".ListInventoryEntries"):
			var req struct{ InstanceId, NextToken string }
			if err := json.Unmarshal(body, &req); err != nil {
				t.Error(err)
			}
			switch {
			case req.InstanceId == "i-b":
				http.Error(w, "secret-error", http.StatusForbidden)
			case req.NextToken == "page2":
				fmt.Fprint(w, `{"CaptureTime":"2026-12-01T00:00:00Z","Entries":[{"Name":"extra","Version":"2"}]}`)
			default:
				fmt.Fprint(w, `{"CaptureTime":"2026-12-01T00:00:00Z","Entries":[{"Name":"shared","Version":"1.2.3"}],"NextToken":"page2"}`)
			}
		case r.URL.Path == "/clusters":
			fmt.Fprint(w, `{"clusters":["test"]}`)
		case r.URL.Path == "/clusters/test":
			fmt.Fprintf(w, `{"cluster":{"name":"test","endpoint":%q,"certificateAuthority":{"data":%q}}}`, kube.URL, ca)
		case strings.TrimSuffix(r.URL.Path, "/") == "/2015-03-31/functions":
			if r.URL.Query().Get("FunctionVersion") != "ALL" {
				t.Error("missing version selector")
			}
			fmt.Fprintf(w, `{"Functions":[{"FunctionName":"app","FunctionArn":%q,"Version":"1"},{"FunctionName":"zip","FunctionArn":%q,"Version":"2"}]}`, arn+"app:1", arn+"zip:2")
		case strings.HasSuffix(r.URL.Path, arn+"app"):
			fmt.Fprintf(w, `{"Configuration":{"PackageType":"Image","Version":"1","Architectures":[%q]},"Code":{"ResolvedImageUri":%q}}`, map[string]string{"arm64": "arm64", "amd64": "x86_64"}[runtime.GOARCH], image)
		case strings.HasSuffix(r.URL.Path, arn+"zip"):
			fmt.Fprint(w, `{"Configuration":{"PackageType":"Zip","Version":"2","Layers":[{"Arn":"arn:aws:lambda:us-east-1:123456789012:layer:example:1"}]},"Code":{}}`)
		case strings.HasPrefix(r.URL.Path, "/2018-10-31/layers"):
			http.Error(w, "secret-error", http.StatusForbidden)
		default:
			t.Errorf("unexpected AWS operation %s %s %s", r.Method, r.URL.Path, target)
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	t.Setenv("AWS_ENDPOINT_URL", api.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", api.URL)
	output := filepath.Join(dir, "out.json")
	args := []string{"aws", "--profile", "inventory", "--region", "us-east-1", "--network", "allow", "--output", output, "--no-cache", "--strict"}
	for _, format := range []string{"ravel-json", "cyclonedx-json", "spdx-json"} {
		qualityCLI(t, 3, append(args, "--format", format)...)
		b := qualityRead(t, output)
		var raw any
		if err := json.Unmarshal(b, &raw); err != nil {
			t.Fatal(err)
		}
		if err := sbomschema.Validate(format, raw); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "Deployment/web") || strings.Contains(string(b), "secret-error") {
			t.Fatal("resource context missing or diagnostic exposed")
		}
		if format != "ravel-json" {
			continue
		}
		var doc model.Document
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		ids := map[string]string{}
		shared := 0
		imageID := ""
		for _, c := range doc.Components {
			ids[c.ID] = c.Name
			if c.Kind == "package" && c.Name == "shared" {
				shared++
			}
			if c.Image != nil {
				if imageID != "" || c.Image.Reference != images["web:2"] {
					t.Fatalf("unexpected image: %+v", c)
				}
				imageID = c.ID
			}
		}
		if imageID == "" || shared != 2 {
			t.Fatalf("image=%q, shared occurrences=%d", imageID, shared)
		}
		users := map[string]bool{}
		for _, e := range doc.Edges {
			if e.To == imageID {
				users[ids[e.From]] = true
			}
		}
		for _, n := range []string{"ecs-web", "eks-web", "app:1"} {
			if !users[n] {
				t.Fatalf("deployment %s cannot be traced to image", n)
			}
		}
		for _, code := range []string{"aws_task_unreadable", "aws_image_digest_unavailable", "aws_zip_unverified", "aws_layer_unreadable", "aws_ssm_inventory_unavailable", "aws_host_application_inventory_only"} {
			if !strings.Contains(string(b), code) {
				t.Fatalf("missing %s", code)
			}
		}
		if doc.Coverage.Packages != 4 {
			t.Fatalf("package count %d", doc.Coverage.Packages)
		}
	}
	qualityCLI(t, 2, "aws", "--region", "us-east-1")
	qualityCLI(t, 2, "aws", "--region", "us-east-1", "--network", "allow", "--services", "bad")
	qualityCLI(t, 2, "aws", "--region=", "--network", "allow")
}

func TestAWSDiscoversEnabledRegions(t *testing.T) {
	dir := isolatedAWS(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "FIXTURE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("AWS_REGION", "eu-central-1")
	const account = "123456789012"
	const source = "aws://" + account
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.Header.Get("Authorization"), "/", 5)
		if len(parts) < 5 {
			t.Error("missing SDK signing region")
			w.WriteHeader(400)
			return
		}
		region := parts[2]
		switch r.PostFormValue("Action") {
		case "GetCallerIdentity":
			if region != "eu-central-1" {
				t.Error("identity did not use configured region")
			}
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:role/test</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "DescribeRegions":
			if region != "eu-central-1" || r.PostFormValue("AllRegions") == "true" {
				t.Error("unexpected region discovery request")
			}
			fmt.Fprint(w, `<DescribeRegionsResponse><regionInfo>
				<item><regionName>us-west-2</regionName><optInStatus>opt-in-not-required</optInStatus></item>
				<item><regionName>eu-west-1</regionName><optInStatus>opt-in-not-required</optInStatus></item>
				<item><regionName>af-south-1</regionName><optInStatus>not-opted-in</optInStatus></item>
				<item><regionName>ap-east-1</regionName><optInStatus>opted-in</optInStatus></item>
				<item><regionName>ap-east-1</regionName><optInStatus>opted-in</optInStatus></item>
				</regionInfo></DescribeRegionsResponse>`)
		default:
			target := r.Header.Get("X-Amz-Target")
			switch region {
			case "ap-east-1", "us-west-2":
				arn := fmt.Sprintf("arn:aws:ecs:%s:%s:cluster/shared", region, account)
				switch {
				case strings.HasSuffix(target, ".ListClusters"):
					fmt.Fprintf(w, `{"clusterArns":[%q]}`, arn)
				case strings.HasSuffix(target, ".ListTasks"):
					fmt.Fprint(w, `{"taskArns":[]}`)
				default:
					t.Errorf("unexpected API %s", target)
					w.WriteHeader(400)
				}
			case "eu-west-1":
				http.Error(w, "access denied", http.StatusForbidden)
			default:
				t.Errorf("scanned unselected region %s", region)
				w.WriteHeader(400)
			}
		}
	}))
	defer api.Close()
	t.Setenv("AWS_ENDPOINT_URL", api.URL)
	output := filepath.Join(dir, "out.json")
	report := filepath.Join(dir, "report.json")
	qualityCLI(t, 3, "aws", "--network", "allow", "--services", "ecs", "--strict", "--no-cache", "--format", "ravel-json", "--output", output, "--report", report)
	var doc model.Document
	var coverage model.Coverage
	if err := json.Unmarshal(qualityRead(t, output), &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(qualityRead(t, report), &coverage); err != nil {
		t.Fatal(err)
	}
	want := []string{"ap-east-1", "eu-west-1", "us-west-2"}
	if doc.Source != source || !slices.Equal(doc.Coverage.Regions, want) || !slices.Equal(coverage.Regions, want) {
		t.Fatalf("unexpected region coverage: source=%s doc=%v report=%v", doc.Source, doc.Coverage.Regions, coverage.Regions)
	}
	if len(coverage.Issues) != 1 || coverage.Issues[0].Code != "aws_discovery_incomplete" || coverage.Issues[0].Scope != source+"/eu-west-1/ecs" || coverage.GraphState != "partial" {
		t.Fatalf("missing regional permission failure: %+v", coverage)
	}
	byContext := map[string]string{}
	for _, c := range doc.Components {
		byContext[c.Context] = c.ID
	}
	parents := map[string]string{}
	for _, edge := range doc.Edges {
		if edge.Kind == "contains" {
			parents[edge.To] = edge.From
		}
	}
	for _, region := range want {
		scope := source + "/" + region
		id := byContext["aws-region "+scope]
		service := byContext["ecs "+scope+"/ecs"]
		if parents[id] != "root" || parents[service] != id {
			t.Fatalf("missing service containment in %s", region)
		}
		if region == "eu-west-1" {
			continue
		}
		cluster := byContext["ecs-cluster arn:aws:ecs:"+region+":"+account+":cluster/shared"]
		if parents[cluster] != service {
			t.Fatalf("missing cluster in %s", region)
		}
	}
}

func TestAWSRegionDiscoveryUnavailable(t *testing.T) {
	dir := isolatedAWS(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "FIXTURE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/") {
			t.Error("wrong default discovery region")
		}
		switch r.PostFormValue("Action") {
		case "GetCallerIdentity":
			fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:role/test</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "DescribeRegions":
			http.Error(w, "access denied", http.StatusForbidden)
		default:
			t.Error("scan proceeded without a region list")
			w.WriteHeader(400)
		}
	}))
	defer api.Close()
	t.Setenv("AWS_ENDPOINT_URL", api.URL)
	out := filepath.Join(dir, "out.json")
	log := qualityCLI(t, 1, "aws", "--network", "allow", "--output", out)
	if !strings.Contains(string(log), "ec2:DescribeRegions") || !strings.Contains(string(log), "--region") {
		t.Fatal("missing discovery diagnostic")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("unexpected SBOM after discovery failure: %v", err)
	}
}
