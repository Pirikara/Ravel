package awsinventory

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/google/go-containerregistry/pkg/name"
)

type ownerRef struct {
	Kind, Name, UID string
	Controller      bool
}
type objectMeta struct {
	Name, Namespace, UID string
	OwnerReferences      []ownerRef
}
type podContainer struct{ Name, Image, ImageID string }

func owner(m objectMeta) ownerRef {
	for _, r := range m.OwnerReferences {
		if r.Controller {
			return r
		}
	}
	return ownerRef{}
}

func (s *inventory) eks(ctx context.Context, root string) error {
	client := eks.NewFromConfig(s.cfg)
	pages := eks.NewListClustersPaginator(client, &eks.ListClustersInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, cluster := range page.Clusters {
			scope := "arn:" + s.partition + ":eks:" + s.cfg.Region + ":" + s.account + ":cluster/" + cluster
			parent := s.node(root, "eks-cluster", scope, cluster)
			if err := s.pods(ctx, client, cluster, scope, parent); err != nil {
				s.issue("aws_kubernetes_inventory_unavailable", "pods", scope)
			}
		}
	}
	return nil
}

type pod struct {
	Metadata objectMeta
	Spec     struct{ Containers, InitContainers, EphemeralContainers []podContainer }
	Status   struct{ ContainerStatuses, InitContainerStatuses, EphemeralContainerStatuses []podContainer }
}

func (s *inventory) pods(ctx context.Context, client *eks.Client, cluster, scope, parent string) error {
	info, err := client.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(cluster)})
	if err != nil || info.Cluster == nil || info.Cluster.CertificateAuthority == nil {
		return errors.New("cluster connection details unavailable")
	}
	id := cluster
	if info.Cluster.OutpostConfig != nil {
		id = aws.ToString(info.Cluster.Id)
	}
	api, err := newKubeAPI(s.cfg, id, aws.ToString(info.Cluster.Endpoint), aws.ToString(info.Cluster.CertificateAuthority.Data))
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	pods, err := listKube[pod](ctx, api, "/api/v1/pods", url.Values{"fieldSelector": {"status.phase=Running"}})
	if err != nil {
		if len(pods) == 0 {
			return err
		}
		s.issue("aws_kubernetes_inventory_unavailable", "pods", scope)
	}
	// ReplicaSets and Jobs can themselves belong to Deployments and CronJobs.
	grandparents := map[string]ownerRef{}
	needed := map[string]bool{}
	for _, p := range pods {
		needed[owner(p.Metadata).Kind] = true
	}
	for _, kind := range []struct{ owner, resource string }{{"ReplicaSet", "/apis/apps/v1/replicasets"}, {"Job", "/apis/batch/v1/jobs"}} {
		if !needed[kind.owner] {
			continue
		}
		list, err := listKube[struct{ Metadata objectMeta }](ctx, api, kind.resource, nil)
		if err != nil {
			s.issue("aws_kubernetes_owners_unreadable", kind.resource, scope)
		}
		for _, item := range list {
			grandparents[item.Metadata.UID] = owner(item.Metadata)
		}
	}
	for _, p := range pods {
		m := p.Metadata
		nsScope := scope + "/namespaces/" + m.Namespace
		ns := s.node(parent, "namespace", nsScope, m.Namespace)
		workload := ns
		ref := owner(m)
		if ref.UID != "" {
			if g := grandparents[ref.UID]; g.UID != "" {
				workload = s.node(ns, g.Kind, nsScope+"/"+g.UID, g.Kind+"/"+g.Name)
			}
			workload = s.node(workload, ref.Kind, nsScope+"/"+ref.UID, ref.Kind+"/"+ref.Name)
		}
		podScope := nsScope + "/pods/" + m.UID
		pod := s.node(workload, "pod", podScope, m.Name)
		groups := []struct {
			kind         string
			spec, status []podContainer
		}{{"container", p.Spec.Containers, p.Status.ContainerStatuses}, {"init", p.Spec.InitContainers, p.Status.InitContainerStatuses}, {"ephemeral", p.Spec.EphemeralContainers, p.Status.EphemeralContainerStatuses}}
		for _, group := range groups {
			ids := map[string]string{}
			for _, c := range group.status {
				ids[c.Name] = c.ImageID
			}
			for _, c := range group.spec {
				loc := podScope + "/" + group.kind + "/" + c.Name
				id := s.node(pod, group.kind, loc, c.Name)
				// Bare runtime IDs may be config digests, not pullable manifests.
				raw := strings.TrimPrefix(ids[c.Name], "docker-pullable://")
				if _, err := name.NewDigest(raw); err != nil {
					s.issue("aws_image_digest_unavailable", c.Name, loc)
					continue
				}
				s.image(ctx, id, loc, raw, "")
			}
		}
	}
	return nil
}
