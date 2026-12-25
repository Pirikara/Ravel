package integration_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestJavaUnidentifiedArchiveRetainsEvidence(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"example/Leaf.class", []byte("fixture")})
	digest := sha256.Sum256(jar)
	dir := t.TempDir()
	name := "leaf-1.2.3.jar"
	file := filepath.Join(dir, name)
	qualityWrite(t, file, jar)
	for _, scan := range []struct {
		target string
		args   []string
	}{
		{file, nil},
		{dir, []string{"--all", "--recursive", "--include-archives"}},
	} {
		doc, output, code := ociTestScan(t, scan.target, scan.args...)
		if code != 0 || len(doc.Components) != 1 || !hasArchiveIssue(doc, "artifact_identity_unresolved") {
			t.Fatal(doc, output)
		}
		c := doc.Components[0]
		if c.Name != name || c.Version != "" || c.PURL != "" || len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" || c.Hashes[0].Content != hex.EncodeToString(digest[:]) {
			t.Fatal(c)
		}
		if len(c.Evidence) != 1 || filepath.Base(c.Evidence[0].InputPath) != name || c.Evidence[0].Method != "artifact-inspection" {
			t.Fatal(c.Evidence)
		}
	}
}

func TestJavaLocalMetadata(t *testing.T) {
	const base = "Manifest-Version: 1.0\r\nImplementation-Title: leaf\r\nImplementation-Version: 2.4\r\n"
	const vendor = "Implementation-Vendor-Id: org.ex\r\n ample\r\n"
	const pomPath = "META-INF/maven/org.example/leaf/pom.xml"
	const pom = "<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>2.4</version></parent><artifactId>leaf</artifactId></project>"
	manifest := func(value string) gemTestEntry { return gemTestEntry{"META-INF/MANIFEST.MF", []byte(value)} }
	const leaf = "leaf-2.4.jar"
	for _, tc := range []struct {
		label, file, identity, version, method string
		entries                                []gemTestEntry
	}{
		{"qualified-manifest", "org.example.leaf-2.4.jar", "org.example:leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest(base + vendor)}},
		{"qualified-dotted-title", "org.example.leaf.api-2.4.jar", "org.example:leaf.api", "2.4", "java-manifest-filename", []gemTestEntry{manifest(strings.Replace(base, "leaf", "leaf.api", 1) + vendor)}},
		{"qualified-conflict", "org.example.leaf-2.4.jar", "leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest(base + vendor), {"META-INF/native-image/other.group/leaf/native-image.properties", nil}}},
		{"wrong-prefix", "other.example.leaf-2.4.jar", "other.example.leaf-2.4.jar", "", "", []gemTestEntry{manifest(base + vendor)}},
		{"unverified-prefix", "org.example.leaf-2.4.jar", "org.example.leaf-2.4.jar", "", "", []gemTestEntry{manifest(base)}},
		{"qualified-pom", "org.example.leaf-2.4.jar", "org.example:leaf", "2.4", "java-pom-filename", []gemTestEntry{{pomPath, []byte(pom)}}},
		{"wrong-pom-prefix", "org.other.leaf-2.4.jar", "org.other.leaf-2.4.jar", "", "", []gemTestEntry{{pomPath, []byte(pom)}}},
		{"wrong-pom-version", "org.example.leaf-2.5.jar", "org.example.leaf-2.5.jar", "", "", []gemTestEntry{{pomPath, []byte(pom)}}},
		{"continued", leaf, "org.example:leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest(base + vendor)}},
		{"no-group", leaf, "leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest(base + "Automatic-Module-Name: wrong.group\n")}},
		{"conflicting-group", leaf, "leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest(base + vendor), {"META-INF/native-image/other.group/leaf/native-image.properties", nil}}},
		{"domain", leaf, "org.example:leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest("Implementation-Title: Leaf Engine\nImplementation-URL: https://example.org\nAutomatic-Module-Name: org.example\nBundle-SymbolicName: org.example\nBundle-Version: 2.4\n")}},
		{"mismatched-domain", leaf, leaf, "", "", []gemTestEntry{manifest("Implementation-Title: Leaf Engine\nImplementation-URL: https://other.org\nAutomatic-Module-Name: org.example\nBundle-SymbolicName: org.example\nBundle-Version: 2.4\n")}},
		{"native-image", leaf, "org.example:leaf", "2.4", "java-manifest-filename", []gemTestEntry{manifest(base), {"META-INF/native-image/org.example/leaf/native-image.properties", nil}}},
		{"named-section", leaf, leaf, "", "", []gemTestEntry{manifest("Manifest-Version: 1.0\n\nName: lib/\n" + base + vendor)}},
		{"duplicate-header", leaf, leaf, "", "", []gemTestEntry{manifest(base + "implementation-version: 2.4\n")}},
		{"duplicate-manifest", leaf, leaf, "", "", []gemTestEntry{manifest(base), manifest(base + vendor)}},
		{"conflicting-version", leaf, leaf, "", "", []gemTestEntry{manifest(strings.Replace(base, "2.4", "2.5", 1) + vendor)}},
		{"renamed", "copy-2.4.jar", "copy-2.4.jar", "", "", []gemTestEntry{manifest(base + vendor)}},
		{"filename-only", leaf, leaf, "", "", []gemTestEntry{manifest("Manifest-Version: 1.0\n")}},
		{"parent", leaf, "org.example:leaf", "2.4", "java-pom-filename", []gemTestEntry{{pomPath, []byte(pom)}}},
		{"pom-path", leaf, leaf, "", "", []gemTestEntry{{pomPath, []byte(strings.Replace(pom, "org.example", "wrong", 1))}}},
		{"foreign-pom", "copy-2.4.jar", "copy-2.4.jar", "", "", []gemTestEntry{{pomPath, []byte(pom)}}},
		{"ambiguous", leaf, leaf, "", "", []gemTestEntry{{pomPath, []byte(pom)}, {pomPath, []byte(pom)}}},
		{"kotlin", "kotlin-test-2.1.0.jar", "org.jetbrains.kotlin:kotlin-test", "2.1.0", "java-manifest-filename", []gemTestEntry{manifest("Implementation-Title: kotlin-test\nImplementation-Vendor: JetBrains\nImplementation-Version: 2.1.0-release-123\n"), {"META-INF/kotlin-test.kotlin_module", nil}}},
		{"groovy", "groovy-xml-3.0.5.jar", "org.codehaus.groovy:groovy-xml", "3.0.5", "java-manifest-filename", []gemTestEntry{manifest("Bundle-SymbolicName: groovy-xml;singleton:=true\nBundle-Version: 3.0.5\nAutomatic-Module-Name: org.codehaus.groovy.xml\n"), {"META-INF/groovy-release-info.properties", nil}}},
		{"osgi", "asm-9.8.jar", "asm", "9.8", "java-manifest-filename", []gemTestEntry{manifest("Bundle-SymbolicName: org.objectweb.asm\nBundle-Version: 9.8\n")}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), tc.file)
			qualityWrite(t, file, embeddedZIP(t, tc.entries...))
			doc, out, code := ociTestScan(t, file)
			if code != 0 || len(doc.Components) != 1 || len(doc.Origins) != 0 {
				t.Fatal(doc, out)
			}
			c := doc.Components[0]
			if c.Name != tc.identity || c.Version != tc.version || len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" {
				t.Fatal(c)
			}
			full := strings.Contains(tc.identity, ":")
			wantPURL := ""
			if full {
				wantPURL = "pkg:maven/" + strings.Replace(tc.identity, ":", "/", 1) + "@" + tc.version
			}
			if c.PURL != wantPURL || hasArchiveIssue(doc, "artifact_identity_unresolved") == full {
				t.Fatal(doc)
			}
			if tc.method != "" && (len(c.Evidence) != 2 || c.Evidence[1].Method != tc.method || !strings.HasPrefix(c.Evidence[1].Pointer, "/META-INF/")) {
				t.Fatal(c.Evidence)
			}
		})
	}
}

func TestJavaManifestLayout(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/MANIFEST.MF", []byte("Project-Name: leaf\nMain-Class: org.example.Main\n")})
	gem := writeGemTestArchive(t, []gemTestEntry{
		{"metadata", []byte("--- !ruby/object:Gem::Specification\nname: sample\nversion: 1.0.0\n")},
		{"data.tar.gz", gemTestPayload(t, "lib/org/example/leaf/1.1/leaf-1.1.jar", jar)},
	})
	doc, out, code := ociTestScan(t, gem)
	if code != 0 || len(doc.Components) != 2 {
		t.Fatal(doc, out)
	}
	for _, c := range doc.Components {
		if c.PURL == "pkg:maven/org.example/leaf@1.1" && c.PURLBasis == "ecosystem_inferred" {
			return
		}
	}
	t.Fatal(doc)
}

func TestJavaMetadataContainers(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/MANIFEST.MF", []byte("Implementation-Title: leaf\nImplementation-Version: 2.4\nImplementation-Vendor-Id: org.example\n")})
	dir := t.TempDir()
	war := filepath.Join(dir, "app.war")
	qualityWrite(t, war, embeddedZIP(t, gemTestEntry{"WEB-INF/lib/leaf-2.4.jar", jar}))
	nug := filepath.Join(dir, "host.nupkg")
	qualityWrite(t, nug, embeddedZIP(t, gemTestEntry{"host.nuspec", []byte("<package><metadata><id>host</id><version>1.0</version></metadata></package>")}, gemTestEntry{"lib/leaf-2.4.jar", jar}))
	layout := ociTestLayout(t)
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "amd64", []ociTestLayer{{entries: []ociTestEntry{{name: "opt/leaf-2.4.jar", data: jar}}}}))
	digest := sha256.Sum256(jar)
	for _, src := range []string{war, nug, layout} {
		doc, out, code := ociTestScan(t, src)
		if code != 0 {
			t.Fatal(out)
		}
		found := 0
		for _, c := range doc.Components {
			if c.PURL == "pkg:maven/org.example/leaf@2.4" && len(c.Evidence) == 2 && strings.HasSuffix(c.Evidence[1].Pointer, "/META-INF/MANIFEST.MF") {
				if len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" || c.Hashes[0].Content != hex.EncodeToString(digest[:]) {
					t.Fatalf("%s: component digest does not match the nested JAR: %v", src, c.Hashes)
				}
				found++
			}
		}
		if found != 1 {
			t.Fatalf("%s: %+v", src, doc)
		}
	}
	for _, format := range []string{"cyclonedx-json", "spdx-json"} {
		raw, err := exec.Command(executable, "scan", war, "--format", format).Output()
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err = json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
		validateMergedSBOMSchema(t, format, body)
		if !bytes.Contains(raw, []byte("java-manifest-filename")) {
			t.Fatal(string(raw))
		}
	}
}

func TestJavaEmbeddedPOM(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/maven/org.example/leaf/pom.xml", []byte("<project><groupId>org.example</groupId><artifactId>leaf</artifactId><version>2.4</version></project>")})
	file := filepath.Join(t.TempDir(), "host.nupkg")
	qualityWrite(t, file, embeddedZIP(t, gemTestEntry{"host.nuspec", []byte("<package><metadata><id>host</id><version>1.0</version></metadata></package>")}, gemTestEntry{"lib/leaf-2.4.jar", jar}))
	doc, out, code := ociTestScan(t, file)
	if code != 0 || len(doc.Components) != 2 {
		t.Fatal(doc, out)
	}
	for _, c := range doc.Components {
		if c.PURL == "pkg:maven/org.example/leaf@2.4" && len(c.Evidence) == 2 && c.Evidence[1].Method == "java-pom-filename" {
			return
		}
	}
	t.Fatal(doc)
}

func TestJavaBundledOutsideClasspath(t *testing.T) {
	jar := embeddedZIP(t, gemTestEntry{"META-INF/maven/org.example/leaf/pom.properties", []byte("groupId=org.example\nartifactId=leaf\nversion=2.4\n")})
	unknown := embeddedZIP(t, gemTestEntry{"org/example/Unknown.class", []byte("fixture")})
	payload := embeddedZIP(t,
		gemTestEntry{"WEB-INF/lib/leaf.jar", jar},
		gemTestEntry{"custom/bootstrap.JAR", jar},
		gemTestEntry{"other/unknown.jar", unknown},
		gemTestEntry{"invalid.jar", []byte("not a JAR")},
		gemTestEntry{"resources/plain.jar", embeddedZIP(t, gemTestEntry{"data.json", []byte("{}")})},
		gemTestEntry{"duplicate.jar", jar}, gemTestEntry{"duplicate.jar", unknown},
	)
	dir := t.TempDir()
	war := filepath.Join(dir, "app.war")
	qualityWrite(t, war, payload)
	layout := ociTestLayout(t)
	ociTestIndex(t, layout, ociTestImage(t, layout, "linux", "arm64", []ociTestLayer{{entries: []ociTestEntry{{name: "opt/app.war", data: payload}}}}))
	digest := sha256.Sum256(jar)
	for _, target := range []string{war, layout} {
		doc, out, code := ociTestScan(t, target)
		if code != 0 || len(doc.Components) != 4 || !hasArchiveIssue(doc, "archive_inventory_partial") {
			t.Fatalf("scan %s: %d %s components=%d issues=%v", target, code, out, len(doc.Components), doc.Coverage.Issues)
		}
		ids := map[string]string{}
		for _, c := range doc.Components {
			pointer := c.Evidence[0].Pointer
			ids[pointer] = c.ID
			switch pointer {
			case "/WEB-INF/lib/leaf.jar", "/custom/bootstrap.JAR":
				if c.PURL != "pkg:maven/org.example/leaf@2.4" || len(c.Hashes) != 1 || c.Hashes[0].Content != hex.EncodeToString(digest[:]) {
					t.Fatal(c)
				}
			case "/other/unknown.jar":
				if c.Name != "unknown.jar" || c.Version != "" || c.PURL != "" || c.Kind != "file" {
					t.Fatal(c)
				}
			case "/":
			default:
				t.Fatalf("unexpected archive member %s", pointer)
			}
		}
		edges := map[string]int{}
		for _, e := range doc.Edges {
			if e.From == ids["/"] {
				edges[e.Kind+":"+e.To]++
			}
		}
		if len(edges) != 4 || edges["depends_on:"+ids["/WEB-INF/lib/leaf.jar"]] != 1 {
			t.Fatalf("wrong classpath: %v %v", edges, ids)
		}
		for _, p := range []string{"/WEB-INF/lib/leaf.jar", "/custom/bootstrap.JAR", "/other/unknown.jar"} {
			if edges["contains:"+ids[p]] != 1 {
				t.Fatalf("missing containment for %s: %v", p, edges)
			}
		}
	}
}
