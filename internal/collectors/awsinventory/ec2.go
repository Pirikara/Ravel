package awsinventory

import (
	"context"
	"errors"
	"strings"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

func (s *inventory) ec2(ctx context.Context, root string) error {
	client := ssm.NewFromConfig(s.cfg)
	pages := ec2.NewDescribeInstancesPaginator(ec2.NewFromConfig(s.cfg), &ec2.DescribeInstancesInput{
		Filters:    []types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"pending", "running", "stopping", "stopped"}}},
		MaxResults: aws.Int32(100),
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, reservation := range page.Reservations {
			for _, vm := range reservation.Instances {
				instance := aws.ToString(vm.InstanceId)
				if instance == "" {
					s.issue("aws_instance_identity_unavailable", "ec2", s.regionScope())
					continue
				}
				arn := "arn:" + s.partition + ":ec2:" + s.cfg.Region + ":" + s.account + ":instance/" + instance
				id := s.node(root, "ec2-instance", arn, instance)
				if err := s.applications(ctx, client, id, instance, arn); err != nil {
					s.issue("aws_ssm_inventory_unavailable", "AWS:Application", arn)
				}
			}
		}
	}
	return nil
}

func (s *inventory) applications(ctx context.Context, client *ssm.Client, parent, instance, scope string) error {
	input := &ssm.ListInventoryEntriesInput{InstanceId: aws.String(instance), TypeName: aws.String("AWS:Application")}
	seen := map[string]bool{}
	packages := map[string]bool{}
	captured := ""
	for {
		page, err := client.ListInventoryEntries(ctx, input)
		if err != nil {
			return err
		}
		at := aws.ToString(page.CaptureTime)
		if at == "" || captured != "" && captured != at {
			return errors.New("missing or inconsistent SSM inventory snapshot")
		}
		captured = at
		for _, e := range page.Entries {
			if e["Name"] == "" {
				s.issue("aws_ssm_record_incomplete", "application name", scope)
				continue
			}
			version := e["Version"]
			if e["Release"] != "" {
				version += "-" + e["Release"]
			}
			if e["Epoch"] != "" && e["Epoch"] != "0" {
				version = e["Epoch"] + ":" + version
			}
			id := "aws:ssm:" + common.ID(strings.Join([]string{scope, e["Name"], version, e["Architecture"], e["PackageId"], e["PackageManager"], e["Publisher"]}, "\x00"))
			if packages[id] {
				continue
			}
			packages[id] = true
			ev := model.Evidence{InputPath: scope, Collector: "aws-ssm-inventory", Method: "AWS:Application", ObservedAt: captured}
			s.doc.Components = append(s.doc.Components, model.Component{ID: id, Kind: "package", Name: e["Name"], Version: version, Context: e["PackageManager"] + " " + e["Architecture"], Evidence: []model.Evidence{ev}})
			s.doc.Edges = append(s.doc.Edges, model.Edge{From: parent, To: id, Kind: "contains", Evidence: ev})
		}
		input.NextToken = page.NextToken
		token := aws.ToString(input.NextToken)
		if token == "" {
			break
		}
		if seen[token] {
			return errors.New("repeated inventory cursor")
		}
		seen[token] = true
	}
	s.issue("aws_host_application_inventory_only", "SSM snapshot "+captured, scope)
	return nil
}
