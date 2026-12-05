package image

import (
	"strings"
	"testing"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dgA  = "sha256:" + hexA
)

func TestParseReference(t *testing.T) {
	tests := []struct {
		in       string
		want     Reference
		str      string
		familiar string
	}{
		{"alpine", Reference{"docker.io", "library/alpine", "latest", ""}, "docker.io/library/alpine:latest", "alpine:latest"},
		{"alpine:3.20", Reference{"docker.io", "library/alpine", "3.20", ""}, "docker.io/library/alpine:3.20", "alpine:3.20"},
		{"library/alpine", Reference{"docker.io", "library/alpine", "latest", ""}, "docker.io/library/alpine:latest", "alpine:latest"},
		{"docker.io/alpine", Reference{"docker.io", "library/alpine", "latest", ""}, "docker.io/library/alpine:latest", "alpine:latest"},
		{"docker.io/library/alpine:3", Reference{"docker.io", "library/alpine", "3", ""}, "docker.io/library/alpine:3", "alpine:3"},
		{"index.docker.io/library/nginx", Reference{"docker.io", "library/nginx", "latest", ""}, "docker.io/library/nginx:latest", "nginx:latest"},
		{"user/app", Reference{"docker.io", "user/app", "latest", ""}, "docker.io/user/app:latest", "user/app:latest"},
		{"user/app:v1.2-rc_3", Reference{"docker.io", "user/app", "v1.2-rc_3", ""}, "docker.io/user/app:v1.2-rc_3", "user/app:v1.2-rc_3"},
		{"library/foo/bar", Reference{"docker.io", "library/foo/bar", "latest", ""}, "docker.io/library/foo/bar:latest", "library/foo/bar:latest"},
		{"a/b/c/d", Reference{"docker.io", "a/b/c/d", "latest", ""}, "docker.io/a/b/c/d:latest", "a/b/c/d:latest"},
		{"ghcr.io/org/app:v1", Reference{"ghcr.io", "org/app", "v1", ""}, "ghcr.io/org/app:v1", "ghcr.io/org/app:v1"},
		{"ghcr.io/app", Reference{"ghcr.io", "app", "latest", ""}, "ghcr.io/app:latest", "ghcr.io/app:latest"},
		{"localhost/app", Reference{"localhost", "app", "latest", ""}, "localhost/app:latest", "localhost/app:latest"},
		{"localhost:5000/probe:1", Reference{"localhost:5000", "probe", "1", ""}, "localhost:5000/probe:1", "localhost:5000/probe:1"},
		{"127.0.0.1:41234/a/b", Reference{"127.0.0.1:41234", "a/b", "latest", ""}, "127.0.0.1:41234/a/b:latest", "127.0.0.1:41234/a/b:latest"},
		{"[::1]:5000/app:x", Reference{"[::1]:5000", "app", "x", ""}, "[::1]:5000/app:x", "[::1]:5000/app:x"},
		{"Registry.Example.COM/app", Reference{"Registry.Example.COM", "app", "latest", ""}, "Registry.Example.COM/app:latest", "Registry.Example.COM/app:latest"},
		{"my-registry:443/app", Reference{"my-registry:443", "app", "latest", ""}, "my-registry:443/app:latest", "my-registry:443/app:latest"},
		// Without a "/", host:port is name:tag, like Docker.
		{"localhost:5000", Reference{"docker.io", "library/localhost", "5000", ""}, "docker.io/library/localhost:5000", "localhost:5000"},
		{"a.b-c__d", Reference{"docker.io", "library/a.b-c__d", "latest", ""}, "docker.io/library/a.b-c__d:latest", "a.b-c__d:latest"},
		{"a---b", Reference{"docker.io", "library/a---b", "latest", ""}, "docker.io/library/a---b:latest", "a---b:latest"},
		{"alpine@" + dgA, Reference{"docker.io", "library/alpine", "", dgA}, "docker.io/library/alpine@" + dgA, "alpine@" + dgA},
		{"alpine:3.20@" + dgA, Reference{"docker.io", "library/alpine", "3.20", dgA}, "docker.io/library/alpine:3.20@" + dgA, "alpine:3.20@" + dgA},
		{"localhost:5000/app@" + dgA, Reference{"localhost:5000", "app", "", dgA}, "localhost:5000/app@" + dgA, "localhost:5000/app@" + dgA},
		{"x:" + strings.Repeat("t", 128), Reference{"docker.io", "library/x", strings.Repeat("t", 128), ""}, "", ""},
		{"x:_Tag.1", Reference{"docker.io", "library/x", "_Tag.1", ""}, "docker.io/library/x:_Tag.1", "x:_Tag.1"},
	}
	for _, tt := range tests {
		got, err := ParseReference(tt.in)
		if err != nil {
			t.Errorf("ParseReference(%q): %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseReference(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
		if tt.str != "" && got.String() != tt.str {
			t.Errorf("ParseReference(%q).String() = %q, want %q", tt.in, got.String(), tt.str)
		}
		if tt.familiar != "" && got.Familiar() != tt.familiar {
			t.Errorf("ParseReference(%q).Familiar() = %q, want %q", tt.in, got.Familiar(), tt.familiar)
		}
		if want := tt.want.Domain + "/" + tt.want.Path; got.Repository() != want {
			t.Errorf("ParseReference(%q).Repository() = %q, want %q", tt.in, got.Repository(), want)
		}
		// The full form parses back to the same reference.
		if again, err := ParseReference(got.String()); err != nil || again != got {
			t.Errorf("ParseReference(%q) round trip: %+v, %v", got.String(), again, err)
		}
	}
}

func TestParseReferenceErrors(t *testing.T) {
	tests := []struct{ in, msg string }{
		{"", "empty reference"},
		{"Alpine", "must be lowercase"},
		{"user/App", "must be lowercase"},
		{"ghcr.io/Org/app", "must be lowercase"},
		{"alpine:", "invalid tag"},
		{"alpine:-x", "invalid tag"},
		{"alpine:a/b", "invalid registry"},
		{"alpine:" + strings.Repeat("t", 129), "invalid tag"},
		{"alpine:t@x", "invalid digest"},
		{"alpine@sha256:abc", "invalid digest"},
		{"alpine@sha256:" + strings.ToUpper(hexA), "invalid digest"},
		{"alpine@sha512:" + hexA + hexA, "unsupported digest algorithm"},
		{"alpine@" + dgA + "@" + dgA, "invalid digest"},
		{"@" + dgA, "missing repository name"},
		{":tag", "missing repository name"},
		{"/alpine", "invalid"},
		{"alpine/", "invalid repository path"},
		{"a//b", "invalid repository path"},
		{"-alpine", "invalid repository path"},
		{"alpine-", "invalid repository path"},
		{"a..b", "invalid repository path"},
		{"a b", "invalid repository path"},
		{"ex ample.com/app", "invalid registry"},
		{"-bad.com/app", "invalid registry"},
		{"host:port/app", "invalid registry"},
		{hexA, "image ID"},
		{"docker.io/" + strings.Repeat("a", 250), "longer than 255"},
	}
	for _, tt := range tests {
		got, err := ParseReference(tt.in)
		if err == nil {
			t.Errorf("ParseReference(%q) = %+v, want an error", tt.in, got)
			continue
		}
		if !strings.Contains(err.Error(), tt.msg) || !strings.Contains(err.Error(), "invalid reference format") {
			t.Errorf("ParseReference(%q) error %q, want it to mention %q", tt.in, err, tt.msg)
		}
	}
}

func TestZeroReference(t *testing.T) {
	var r Reference
	if r.String() != "" || r.Familiar() != "" || r.Repository() != "" {
		t.Errorf("zero reference: %q %q %q", r.String(), r.Familiar(), r.Repository())
	}
}
