package awsinventory

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/google/go-containerregistry/pkg/name"
)

func pinned(image, digest string) string {
	ref, err := name.ParseReference(image)
	if err != nil {
		return ""
	}
	if digest == "" {
		if d, ok := ref.(name.Digest); ok {
			return d.Name()
		}
		return ""
	}
	return ref.Context().Name() + "@" + digest
}

func (s *inventory) ecs(ctx context.Context, root string) error {
	client := ecs.NewFromConfig(s.cfg)
	clusters := ecs.NewListClustersPaginator(client, &ecs.ListClustersInput{})
	for clusters.HasMorePages() {
		page, err := clusters.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, cluster := range page.ClusterArns {
			parent := s.node(root, "ecs-cluster", cluster, cluster)
			tasks := ecs.NewListTasksPaginator(client, &ecs.ListTasksInput{Cluster: aws.String(cluster), DesiredStatus: types.DesiredStatusRunning, MaxResults: aws.Int32(100)})
			for tasks.HasMorePages() {
				page, err := tasks.NextPage(ctx)
				if err != nil {
					s.issue("aws_tasks_unlisted", "ecs", cluster)
					break
				}
				if len(page.TaskArns) > 0 {
					s.describeTasks(ctx, client, cluster, parent, page.TaskArns)
				}
			}
		}
	}
	return nil
}

func (s *inventory) describeTasks(ctx context.Context, client *ecs.Client, cluster, parent string, batch []string) {
	page, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: aws.String(cluster), Tasks: batch})
	if err != nil {
		for _, arn := range batch {
			s.issue("aws_task_unreadable", "ecs", arn)
		}
		return
	}
	found := map[string]bool{}
	for _, t := range page.Tasks {
		arn := aws.ToString(t.TaskArn)
		found[arn] = true
		if aws.ToString(t.LastStatus) != "RUNNING" {
			s.issue("aws_task_state_changed", aws.ToString(t.LastStatus), arn)
			continue
		}
		owner := parent
		if service, ok := strings.CutPrefix(aws.ToString(t.Group), "service:"); ok {
			owner = s.node(parent, "ecs-service", cluster+"/"+service, service)
		}
		task := s.node(owner, "ecs-task", arn, arn)
		if len(t.Containers) == 0 {
			s.issue("aws_task_containers_unavailable", "ecs", arn)
		}
		for _, c := range t.Containers {
			scope := aws.ToString(c.ContainerArn)
			if scope == "" {
				scope = arn + "/" + aws.ToString(c.Name)
			}
			node := s.node(task, "ecs-container", scope, aws.ToString(c.Name))
			s.image(ctx, node, scope, pinned(aws.ToString(c.Image), aws.ToString(c.ImageDigest)), "")
		}
	}
	for _, arn := range batch {
		if !found[arn] {
			s.issue("aws_task_unreadable", "ecs", arn)
		}
	}
}
