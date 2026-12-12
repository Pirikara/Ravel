package awsinventory

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/oci"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

// Options selects one account through the SDK credential chain. An empty
// Region inventories all enabled regions in the account's partition.
type Options struct {
	Region, Profile string
	Services        []string
	Cache           *oci.AnalysisCache
}

type inventory struct {
	cache              *oci.AnalysisCache
	cfg                aws.Config
	doc                model.Document
	account, partition string
	nodes              map[string]string
	links              map[[2]string]bool
	images             map[[2]string]string
}

var regionPattern = regexp.MustCompile("^[a-z][a-z0-9-]*-[0-9]+$")
var accountPattern = regexp.MustCompile("^[0-9]{12}$")

func Validate(o Options) error {
	if o.Region != "" && !regionPattern.MatchString(o.Region) {
		return errors.New("invalid AWS region")
	}
	if strings.HasPrefix(o.Profile, "-") {
		return errors.New("invalid AWS profile")
	}
	used := map[string]bool{}
	for _, service := range o.Services {
		switch service {
		case "ecs", "eks", "lambda", "ec2":
		default:
			return fmt.Errorf("unknown AWS service %q", service)
		}
		if used[service] {
			return fmt.Errorf("duplicate AWS service %q", service)
		}
		used[service] = true
	}
	if len(o.Services) == 0 {
		return errors.New("select at least one AWS service")
	}
	return nil
}

func Collect(ctx context.Context, o Options) (model.Document, error) {
	if err := Validate(o); err != nil {
		return model.Document{}, err
	}
	opts := []func(*config.LoadOptions) error{
		config.WithDefaultRegion("us-east-1"),
		config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(2 * time.Minute)),
	}
	if o.Region != "" {
		opts = append(opts, config.WithRegion(o.Region))
	}
	if o.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(o.Profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return model.Document{}, errors.New("cannot load AWS SDK configuration")
	}
	caller, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return model.Document{}, errors.New("cannot identify AWS account with the configured credentials")
	}
	account := aws.ToString(caller.Account)
	parts := strings.SplitN(aws.ToString(caller.Arn), ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || !accountPattern.MatchString(account) || parts[4] != account {
		return model.Document{}, errors.New("invalid AWS account identity")
	}
	regionNames := []string{o.Region}
	source := "aws://" + account
	if o.Region == "" {
		regionNames, err = enabledRegions(ctx, cfg)
		if err != nil {
			return model.Document{}, err
		}
	} else {
		source += "/" + o.Region
	}
	s := inventory{account: account, partition: parts[1], cfg: cfg, cache: o.Cache, nodes: map[string]string{}, links: map[[2]string]bool{}, images: map[[2]string]string{}}
	s.doc = common.NewDocument(source, source, "aws", nil)
	s.doc.Metadata = &model.Metadata{Lifecycles: []string{"operations"}}
	for _, region := range regionNames {
		s.cfg.Region = region
		parent := "root"
		if o.Region == "" {
			parent = s.node(parent, "aws-region", s.regionScope(), region)
		}
		s.doc.Coverage.Regions = append(s.doc.Coverage.Regions, region)
		if err := s.collectServices(ctx, parent, o.Services); err != nil {
			return model.Document{}, err
		}
	}
	common.Finalize(&s.doc)
	// Coverage.Packages excludes cloud resource nodes.
	s.doc.Coverage.Packages = 0
	for _, c := range s.doc.Components {
		if c.Kind == "package" {
			s.doc.Coverage.Packages++
		}
	}
	return s.doc, nil
}

func enabledRegions(ctx context.Context, cfg aws.Config) ([]string, error) {
	out, err := ec2.NewFromConfig(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("cannot discover enabled regions using ec2:DescribeRegions in %s. Check access or specify --region", cfg.Region)
	}
	regions := make([]string, 0, len(out.Regions))
	for _, r := range out.Regions {
		if aws.ToString(r.OptInStatus) == "not-opted-in" {
			continue
		}
		region := aws.ToString(r.RegionName)
		if !regionPattern.MatchString(region) {
			return nil, errors.New("ec2:DescribeRegions returned an invalid region")
		}
		regions = append(regions, region)
	}
	if len(regions) == 0 {
		return nil, errors.New("ec2:DescribeRegions returned no enabled regions")
	}
	slices.Sort(regions)
	return slices.Compact(regions), nil
}

func (s *inventory) regionScope() string {
	return "aws://" + s.account + "/" + s.cfg.Region
}

func (s *inventory) collectServices(ctx context.Context, parent string, services []string) error {
	for _, service := range services {
		scope := s.regionScope() + "/" + service
		root := s.node(parent, service, scope, service)
		var err error
		switch service {
		case "ecs":
			err = s.ecs(ctx, root)
		case "lambda":
			err = s.lambda(ctx, root)
		case "eks":
			err = s.eks(ctx, root)
		case "ec2":
			err = s.ec2(ctx, root)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			s.issue("aws_discovery_incomplete", service, scope)
		}
	}
	return nil
}

func (s *inventory) issue(code, what, scope string) {
	s.doc.Coverage.Issues = append(s.doc.Coverage.Issues, model.Issue{Code: code, Name: what, Scope: scope})
	s.doc.Coverage.GraphState = "partial"
	s.doc.Coverage.OriginState = "partial"
}

func observation(scope string) model.Evidence {
	return model.Evidence{InputPath: scope, Collector: "aws-inventory", Method: "cloud-api"}
}

func (s *inventory) link(from, to, kind, scope string) {
	k := [2]string{from, to}
	if s.links[k] {
		return
	}
	s.links[k] = true
	s.doc.Edges = append(s.doc.Edges, model.Edge{From: from, To: to, Kind: kind, Evidence: observation(scope)})
}

func (s *inventory) node(parent, kind, resource, label string) string {
	key := kind + "\x00" + resource
	id := s.nodes[key]
	if id == "" {
		id = "aws:" + common.ID(key)
		s.nodes[key] = id
		s.doc.Components = append(s.doc.Components, model.Component{ID: id, Kind: "application", Name: label, Context: kind + " " + resource, Evidence: []model.Evidence{observation(resource)}})
	}
	s.link(parent, id, "contains", resource)
	return id
}

var ecrHost = regexp.MustCompile("^[0-9]{12}\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com(?:\\.cn)?$")

type ecrKeys struct {
	cfg          aws.Config
	host, region string
}

func (k ecrKeys) Resolve(r authn.Resource) (authn.Authenticator, error) {
	return k.ResolveContext(context.Background(), r)
}

func (k ecrKeys) ResolveContext(ctx context.Context, r authn.Resource) (authn.Authenticator, error) {
	if r.RegistryStr() != k.host {
		return authn.Anonymous, nil
	}
	client := ecr.NewFromConfig(k.cfg, func(o *ecr.Options) { o.Region = k.region })
	out, err := client.GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return nil, err
	}
	for _, entry := range out.AuthorizationData {
		// An ECR token can be used with any registry the principal can access.
		raw, err := base64.StdEncoding.DecodeString(aws.ToString(entry.AuthorizationToken))
		user, password, ok := strings.Cut(string(raw), ":")
		if err == nil && ok && user == "AWS" && password != "" {
			return &authn.Basic{Username: user, Password: password}, nil
		}
	}
	return nil, errors.New("ECR did not return a registry credential")
}

func (s *inventory) image(ctx context.Context, parent, scope, reference, platform string) {
	ref, err := name.NewDigest(reference)
	if err != nil {
		s.issue("aws_image_digest_unavailable", "image", scope)
		return
	}
	key := [2]string{ref.Name(), platform}
	id, done := s.images[key]
	if !done {
		var keys authn.Keychain = authn.DefaultKeychain
		if m := ecrHost.FindStringSubmatch(ref.Context().RegistryStr()); m != nil {
			keys = ecrKeys{s.cfg, m[0], m[1]}
		}
		doc, err := oci.CollectDeploymentImage(ctx, ref.Name(), platform, s.cache, keys)
		if err == nil && len(doc.Coverage.Platforms) == 1 {
			selected := doc.Coverage.Platforms[0]
			id = "aws:image:" + common.ID(doc.Source+"\x00"+selected)
			s.images[[2]string{doc.Source, selected}] = id
			s.images[[2]string{doc.Source, ""}] = id
			if _, exists := s.nodes[id]; !exists {
				s.nodes[id] = id
				s.doc.Components = append(s.doc.Components, model.Component{ID: id, Kind: "container", Name: ref.Context().Name(), Platform: selected, Version: strings.SplitN(doc.Source, "@", 2)[1], Image: &model.ImageIdentity{Reference: doc.Source, Platform: selected}, Evidence: []model.Evidence{observation(doc.Source)}})
				if err := common.AppendArtifact(&s.doc, doc, id, doc.Source, "image="+doc.Source); err != nil {
					s.issue("aws_artifact_inventory_incomplete", "image", scope)
				}
			}
		}
		s.images[key] = id
	}
	if id == "" {
		s.issue("aws_image_unscanned", ref.Name(), scope)
		id = "aws:unscanned-image:" + common.ID(ref.Name()+"\x00"+platform)
		if s.nodes[id] == "" {
			s.nodes[id] = id
			s.doc.Components = append(s.doc.Components, model.Component{ID: id, Kind: "container", Name: ref.Context().Name(), Version: ref.DigestStr(), Platform: platform, Context: "unscanned deployment reference " + ref.Name(), Evidence: []model.Evidence{observation(scope)}})
		}
	}
	s.link(parent, id, "depends_on", scope)
}
