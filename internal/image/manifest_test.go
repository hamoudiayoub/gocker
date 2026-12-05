package image

import (
	"runtime"
	"strings"
	"testing"
)

func TestParsePlatform(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", "linux/" + runtime.GOARCH},
		{"linux/amd64", "linux/amd64"},
		{"linux/x86_64", "linux/amd64"},
		{"linux/amd64/v1", "linux/amd64"},
		{"linux/amd64/v3", "linux/amd64/v3"},
		{"linux/arm64", "linux/arm64/v8"},
		{"linux/aarch64", "linux/arm64/v8"},
		{"linux/arm64/v8", "linux/arm64/v8"},
		{"Linux/ARM64/V8", "linux/arm64/v8"},
		{"linux/arm/7", "linux/arm/v7"},
		{"linux/armhf", "linux/arm/v7"},
		{"linux/386", "linux/386"},
	}
	if runtime.GOARCH == "arm64" {
		tests[0].want = "linux/arm64/v8"
	}
	for _, tt := range tests {
		p, err := parsePlatform(tt.in)
		if err != nil || p.String() != tt.want {
			t.Errorf("parsePlatform(%q) = %q, %v; want %q", tt.in, p, err, tt.want)
		}
	}
	for _, in := range []string{"linux", "linux/", "/amd64", "linux/amd64/v1/x", "windows/amd64", "darwin/arm64"} {
		if p, err := parsePlatform(in); err == nil {
			t.Errorf("parsePlatform(%q) = %q, want an error", in, p)
		}
	}
}

func TestSelectManifest(t *testing.T) {
	d := func(n byte, os, arch, variant string) descriptor {
		return descriptor{
			MediaType: mediaTypeOCIManifest,
			Digest:    "sha256:" + strings.Repeat(string('0'+n), 64),
			Platform:  &platform{OS: os, Architecture: arch, Variant: variant},
		}
	}
	index := &manifestDoc{SchemaVersion: 2, Manifests: []descriptor{
		{MediaType: mediaTypeOCIManifest, Digest: "sha256:" + strings.Repeat("9", 64)}, // no platform
		d(1, "unknown", "unknown", ""),
		d(2, "linux", "amd64", "v3"),
		d(3, "linux", "amd64", ""),
		d(4, "linux", "arm", "v6"),
		d(5, "linux", "arm", "v7"),
		d(6, "linux", "arm64", "v8"),
		d(7, "windows", "amd64", ""),
	}}
	tests := []struct {
		want  string
		digit byte
	}{
		{"linux/amd64", 3},    // exact (no variant) wins over the earlier v3
		{"linux/amd64/v3", 2}, // explicit variant
		{"linux/arm64", 6},    // arm64 == arm64/v8
		{"linux/arm64/v8", 6},
		{"linux/arm/v7", 5},
		{"linux/arm/6", 4},
		{"linux/arm", 4}, // no variant asked: first arm entry
	}
	for _, tt := range tests {
		p, err := parsePlatform(tt.want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := selectManifest(index, p)
		if err != nil {
			t.Errorf("%s: %v", tt.want, err)
			continue
		}
		if want := "sha256:" + strings.Repeat(string('0'+tt.digit), 64); got.Digest != want {
			t.Errorf("%s: picked %s, want %s", tt.want, got.Digest, want)
		}
	}

	// arm64 without a variant in the index matches linux/arm64(/v8).
	plain := &manifestDoc{SchemaVersion: 2, Manifests: []descriptor{d(1, "linux", "aarch64", "")}}
	if _, err := selectManifest(plain, platform{OS: "linux", Architecture: "arm64"}.normalize()); err != nil {
		t.Errorf("arm64 without variant: %v", err)
	}

	p, _ := parsePlatform("linux/s390x")
	_, err := selectManifest(index, p)
	if err == nil || !strings.Contains(err.Error(), "no matching manifest for linux/s390x") ||
		!strings.Contains(err.Error(), "linux/amd64/v3, linux/amd64, linux/arm/v6") || strings.Contains(err.Error(), "unknown") {
		t.Errorf("no match: %v", err)
	}

	bad := &manifestDoc{SchemaVersion: 2, Manifests: []descriptor{{Digest: "sha256:../../etc", Platform: &platform{OS: "linux", Architecture: "amd64"}}}}
	if _, err := selectManifest(bad, platform{OS: "linux", Architecture: "amd64"}); err == nil {
		t.Error("an invalid digest was selected")
	}
}

func TestParseManifest(t *testing.T) {
	manifest := `{"schemaVersion":2,"config":{"mediaType":"` + mediaTypeOCIConfig + `","digest":"` + dgA + `","size":2},"layers":[]}`
	index := `{"schemaVersion":2,"manifests":[]}`
	tests := []struct {
		ct, body string
		index    bool
		err      string
	}{
		{mediaTypeOCIManifest, manifest, false, ""},
		{mediaTypeDockerManifest + "; charset=utf-8", manifest, false, ""},
		{"application/json", manifest, false, ""}, // shape decides
		{"", `{"schemaVersion":2,"mediaType":"` + mediaTypeOCIIndex + `","manifests":[]}`, true, ""},
		{mediaTypeDockerList, index, true, ""},
		{"text/plain", index, true, ""},
		{mediaTypeDockerSchema1Signed, `{"schemaVersion":1}`, false, "schema 1"},
		{"application/json", `{"schemaVersion":1,"fsLayers":[]}`, false, "schema 1"},
		{mediaTypeOCIManifest, `{"schemaVersion":2}`, false, "no config"},
		{"", `{"schemaVersion":2}`, false, "unsupported manifest media type"},
		{mediaTypeOCIManifest, `{"schemaVersion":3,"config":{}}`, false, "schema version 3"},
		{mediaTypeOCIManifest, `not json`, false, "parse manifest"},
	}
	for _, tt := range tests {
		doc, err := parseManifest(tt.ct, []byte(tt.body))
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("parseManifest(%q, %s) error %v, want %q", tt.ct, tt.body, err, tt.err)
			}
			continue
		}
		if err != nil || doc.isIndex() != tt.index {
			t.Errorf("parseManifest(%q, %s) = %+v, %v; want index=%v", tt.ct, tt.body, doc, err, tt.index)
		}
	}
}

func TestCheckImageManifest(t *testing.T) {
	ok := descriptor{MediaType: mediaTypeOCILayerGzip, Digest: dgA}
	tests := []struct {
		config descriptor
		layer  descriptor
		err    string
	}{
		{descriptor{MediaType: mediaTypeDockerConfig, Digest: dgA}, ok, ""},
		{descriptor{MediaType: mediaTypeOCIConfig, Digest: dgA}, descriptor{MediaType: mediaTypeOCILayer, Digest: dgA}, ""},
		{descriptor{Digest: dgA}, descriptor{MediaType: mediaTypeDockerLayer, Digest: dgA}, ""},
		{descriptor{MediaType: "application/vnd.cncf.helm.config.v1+json", Digest: dgA}, ok, "not a container image"},
		{descriptor{MediaType: mediaTypeOCIConfig, Digest: "sha256:x"}, ok, "invalid config digest"},
		{descriptor{MediaType: mediaTypeOCIConfig, Digest: dgA}, descriptor{MediaType: mediaTypeOCILayerGzip, Digest: "../x"}, "invalid digest"},
		{descriptor{MediaType: mediaTypeOCIConfig, Digest: dgA}, descriptor{MediaType: mediaTypeOCILayerZstd, Digest: dgA}, "zstd-compressed layers are not supported"},
		{descriptor{MediaType: mediaTypeOCIConfig, Digest: dgA}, descriptor{MediaType: mediaTypeDockerForeignLayer, Digest: dgA}, "foreign"},
		{descriptor{MediaType: mediaTypeOCIConfig, Digest: dgA}, descriptor{MediaType: "application/x-weird", Digest: dgA}, "unsupported layer media type"},
	}
	for _, tt := range tests {
		c := tt.config
		err := checkImageManifest(&manifestDoc{SchemaVersion: 2, Config: &c, Layers: []descriptor{tt.layer}})
		if (tt.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.err)) {
			t.Errorf("config %+v layer %+v: error %v, want %q", tt.config, tt.layer, err, tt.err)
		}
	}
}

func TestParseConfig(t *testing.T) {
	doc := &manifestDoc{Layers: []descriptor{{Digest: dgA}}}
	good := `{"os":"linux","architecture":"arm64","variant":"v8","created":"bad date","config":{"Cmd":["sh"],"StopSignal":"SIGINT"},"rootfs":{"type":"layers","diff_ids":["` + dgA + `"]}}`
	c, err := parseConfig([]byte(good), doc)
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := ParseReference("alpine:3.20")
	img := imageFromConfig(ref, dgA, &manifestDoc{Config: &descriptor{Digest: dgA}, Layers: []descriptor{{Digest: dgA, Size: 7}}}, c, platform{})
	if img.Platform != "linux/arm64/v8" || !img.Created.IsZero() || img.Config.StopSignal != "SIGINT" || img.Size != 7 ||
		img.Tag != "3.20" || img.Repository != "docker.io/library/alpine" || img.Config.Cmd[0] != "sh" {
		t.Errorf("imageFromConfig = %+v", img)
	}

	for body, msg := range map[string]string{
		`{"os":"windows","rootfs":{"diff_ids":["` + dgA + `"]}}`: "only linux",
		`{"os":"linux","rootfs":{"diff_ids":[]}}`:                "lists 0 diff_ids but the manifest has 1 layers",
		`{"os":"linux","rootfs":{"diff_ids":["sha256:short"]}}`:  "invalid diff_id",
		`{"rootfs":{"type":"other","diff_ids":["` + dgA + `"]}}`: "rootfs type",
		`[]`: "parse image config",
	} {
		if _, err := parseConfig([]byte(body), doc); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("parseConfig(%s) error %v, want %q", body, err, msg)
		}
	}
}
