package awsinventory

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Pirikara/Ravel/internal/collectors/common"
	"github.com/Pirikara/Ravel/internal/collectors/javaarchive"
	"github.com/Pirikara/Ravel/internal/collectors/npm"
	"github.com/Pirikara/Ravel/internal/collectors/oci"
	"github.com/Pirikara/Ravel/internal/collectors/python"
	"github.com/Pirikara/Ravel/internal/model"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

func (s *inventory) lambda(ctx context.Context, root string) error {
	client := lambda.NewFromConfig(s.cfg)
	pages := lambda.NewListFunctionsPaginator(client, &lambda.ListFunctionsInput{FunctionVersion: types.FunctionVersionAll})
	layers := map[string]string{}
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, f := range page.Functions {
			s.function(ctx, client, root, f, layers)
		}
	}
	return nil
}

func (s *inventory) function(ctx context.Context, client *lambda.Client, root string, f types.FunctionConfiguration, layers map[string]string) {
	fname, qualifier := aws.ToString(f.FunctionName), aws.ToString(f.Version)
	arnParts := strings.Split(aws.ToString(f.FunctionArn), ":")
	if (len(arnParts) != 7 && len(arnParts) != 8) || arnParts[5] != "function" || arnParts[6] != fname || fname == "" || qualifier == "" {
		s.issue("aws_function_identity_unavailable", "lambda", s.regionScope())
		return
	}
	arn := strings.Join(arnParts[:7], ":")
	parent := s.node(root, "lambda-function", arn, fname)
	scope := arn + ":" + qualifier
	version := s.node(parent, "lambda-version", scope, fname+":"+qualifier)
	v, err := client.GetFunction(ctx, &lambda.GetFunctionInput{FunctionName: aws.String(arn), Qualifier: f.Version})
	if err != nil || v.Configuration == nil || aws.ToString(v.Configuration.Version) != qualifier {
		s.issue("aws_function_unreadable", fname, scope)
		return
	}
	code := v.Code
	if code == nil {
		code = &types.FunctionCodeLocation{}
	}
	switch v.Configuration.PackageType {
	case "Image":
		platform := ""
		if len(v.Configuration.Architectures) == 1 {
			switch v.Configuration.Architectures[0] {
			case "arm64":
				platform = "linux/arm64"
			case "x86_64":
				platform = "linux/amd64"
			}
		}
		s.image(ctx, version, scope, aws.ToString(code.ResolvedImageUri), platform)
	case "Zip":
		s.zip(ctx, version, scope, aws.ToString(code.Location), aws.ToString(v.Configuration.CodeSha256))
		for _, layer := range v.Configuration.Layers {
			arn := aws.ToString(layer.Arn)
			if arn == "" {
				s.issue("aws_layer_unreadable", "lambda", scope)
				continue
			}
			id, known := layers[arn]
			if !known {
				id = s.node(root, "lambda-layer-version", arn, arn)
				layers[arn] = id
				out, err := client.GetLayerVersionByArn(ctx, &lambda.GetLayerVersionByArnInput{Arn: layer.Arn})
				if err != nil || out.Content == nil {
					s.issue("aws_layer_unreadable", "lambda", arn)
				} else {
					s.zip(ctx, id, arn, aws.ToString(out.Content.Location), aws.ToString(out.Content.CodeSha256))
				}
			}
			s.link(version, id, "depends_on", scope)
		}
	default:
		s.issue("aws_function_package_type_unhandled", string(v.Configuration.PackageType), scope)
	}
}

const maxZIP = 256 << 20

func fetchZIP(ctx context.Context, client *http.Client, dst io.Writer, location, hash string) (int64, error) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return 0, errors.New("invalid deployment download")
	}
	digest, err := base64.StdEncoding.DecodeString(hash)
	if err != nil || len(digest) != 32 {
		return 0, errors.New("invalid deployment checksum")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return 0, errors.New("invalid deployment download")
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, errors.New("deployment download failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > maxZIP {
		return 0, errors.New("deployment download unavailable or too large")
	}
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(res.Body, maxZIP+1))
	if err != nil || size > maxZIP {
		return 0, errors.New("deployment download incomplete")
	}
	if !bytes.Equal(h.Sum(nil), digest) {
		return 0, errors.New("deployment checksum mismatch")
	}
	return size, nil
}

func (s *inventory) zip(ctx context.Context, parent, scope, location, hash string) {
	file, err := os.CreateTemp("", "ravel-function-*.zip")
	if err != nil {
		s.issue("aws_zip_unverified", "temporary storage", scope)
		return
	}
	defer os.Remove(file.Name())
	defer file.Close()
	client := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	size, err := fetchZIP(ctx, &client, file, location, hash)
	if err != nil {
		s.issue("aws_zip_unverified", "deployment archive", scope)
		return
	}
	digest, _ := base64.StdEncoding.DecodeString(hash)
	archiveID := s.node(parent, "lambda-archive", scope+"@sha256:"+hex.EncodeToString(digest), "deployment.zip")
	if err = s.scanZIP(archiveID, scope+"@sha256:"+hex.EncodeToString(digest), file, size); err != nil {
		s.issue("aws_zip_inventory_incomplete", "deployment archive", scope)
	}
}

func (s *inventory) scanZIP(parent, scope string, reader io.ReaderAt, size int64) error {
	z, err := zip.NewReader(reader, size)
	if err != nil {
		return err
	}
	if len(z.File) > 50000 {
		return errors.New("too many ZIP entries")
	}
	// These are packaged occurrences. Overlapping function/layer files may have
	// different runtime precedence, and source-only dependencies are not observed.
	s.issue("aws_zip_metadata_only", "npm, Python, Java archive and embedded Go build metadata", scope)
	paths := map[string]*zip.File{}
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		p := f.Name
		if p == "." || path.Clean(p) != p || strings.HasPrefix(p, "/") || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "\\") || paths[p] != nil {
			return errors.New("invalid or duplicate ZIP entry")
		}
		paths[p] = f
	}
	remaining := int64(maxZIP)
	for _, f := range z.File {
		p := f.Name
		if f.FileInfo().IsDir() {
			continue
		}
		if !f.Mode().IsRegular() {
			s.issue("aws_zip_nonregular_entry", p, scope)
			continue
		}
		// Lambda also installs Python distributions at the archive root or python/.
		metadata := p
		if path.Dir(path.Dir(p)) == "." || path.Dir(path.Dir(p)) == "python" {
			metadata = "site-packages/" + path.Base(path.Dir(p)) + "/" + path.Base(p)
		}
		isNode := npm.IsInstalledPackagePath(p) && !npm.IsPnpmStorePackagePath(p)
		isPython := python.IsInstalledMetadataPath(metadata)
		isJar := strings.HasSuffix(strings.ToLower(p), ".jar") || strings.HasSuffix(strings.ToLower(p), ".war")
		if !isNode && !isPython && !isJar {
			if err := s.scanZIPExecutable(parent, scope, f, &remaining); err != nil {
				s.issue("aws_zip_member_unreadable", p, scope)
			}
			continue
		}
		limit := int64(2 << 20)
		if isJar {
			limit = 64 << 20
		}
		limit = min(limit, remaining)
		if f.UncompressedSize64 > uint64(limit) {
			s.issue("aws_zip_member_too_large", p, scope)
			continue
		}
		content, err := readMember(f, limit)
		if err != nil {
			return err
		}
		remaining -= int64(len(content))
		src := scope + "!/" + p
		var doc model.Document
		switch {
		case isNode:
			doc, err = npm.CollectInstalledPackage(content, src, scope, p)
		case isPython:
			doc, err = python.CollectInstalledMetadata(content, src, scope, metadata)
			if err == nil && len(doc.Components) == 1 {
				if metadata != p {
					doc.Components[0].Context = "location=" + path.Dir(path.Dir(p))
				}
				if strings.HasSuffix(p, ".dist-info/METADATA") {
					sidecar := paths[path.Join(path.Dir(p), "direct_url.json")]
					if sidecar != nil {
						addPythonOrigin(&doc, scope, sidecar, &remaining)
					}
				}
			}
		case isJar:
			doc, err = javaarchive.CollectBytes(content, src, scope)
		}
		if err != nil {
			s.issue("aws_zip_member_unreadable", p, scope)
			continue
		}
		// Each archive entry is a separate input; Maven coordinates can recur.
		file := s.node(parent, "archive-member", src, p)
		if err = common.AppendArtifact(&s.doc, doc, file, src, "archive="+scope); err != nil {
			return err
		}
	}
	return nil
}

// Probe the ELF signature independently of the member name and ZIP Unix mode.
// A matching member is spooled once for bounded random access and CRC checking.
func (s *inventory) scanZIPExecutable(parent, scope string, f *zip.File, remaining *int64) error {
	const prefixSize = 4
	if f.UncompressedSize64 < prefixSize {
		return nil
	}
	if *remaining < prefixSize {
		s.issue("aws_zip_member_too_large", f.Name, scope)
		return nil
	}
	r, err := f.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	var prefix [prefixSize]byte
	*remaining -= prefixSize
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	if string(prefix[:]) != "\x7fELF" {
		return nil
	}
	if f.UncompressedSize64-prefixSize > uint64(*remaining) {
		s.issue("aws_zip_member_too_large", f.Name, scope)
		return nil
	}
	size := int64(f.UncompressedSize64)
	*remaining -= size - prefixSize
	file, err := os.CreateTemp("", "ravel-lambda-elf-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(prefix[:]); err != nil {
		return err
	}
	n, err := io.Copy(file, io.LimitReader(r, size-prefixSize+1))
	if err != nil || n != size-prefixSize {
		return errors.New("invalid ZIP executable")
	}
	source := scope + "!/" + f.Name
	doc, found, err := oci.CollectGoBinary(file, size, source, scope, f.Name)
	if err != nil || !found {
		return err
	}
	return common.AppendArtifact(&s.doc, doc, parent, source, "archive="+scope)
}

func readMember(f *zip.File, limit int64) ([]byte, error) {
	if !f.Mode().IsRegular() || f.UncompressedSize64 > uint64(limit) {
		return nil, errors.New("unsupported ZIP entry")
	}
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid ZIP entry")
	}
	return data, nil
}

func addPythonOrigin(doc *model.Document, scope string, f *zip.File, remaining *int64) {
	c := &doc.Components[0]
	source := scope + "!/" + f.Name
	data, err := readMember(f, min(*remaining, common.MaxPythonDirectURLBytes))
	code := "python_direct_url_invalid"
	if err == nil {
		*remaining -= int64(len(data))
		ev := common.Evidence(source, "python-direct-url", "/url", data)
		ev.Method = "installed-source-record"
		var origin model.Origin
		origin, code = common.PythonDirectURL(data, c.ID, ev)
		if code == "" {
			doc.Origins = append(doc.Origins, origin)
			c.Evidence = append(c.Evidence, ev)
			for i, issue := range doc.Coverage.Issues {
				if issue.Code == "distribution_source_unavailable" && issue.Scope == c.ID {
					doc.Coverage.Issues[i].Code = "installed_distribution_origin_unverified"
				}
			}
			doc.Coverage.OriginState = "partial"
			return
		}
	}
	doc.Coverage.Issues = append(doc.Coverage.Issues, model.Issue{Code: code, Name: c.Name, Scope: source})
}
