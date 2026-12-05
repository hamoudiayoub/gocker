package image

import (
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestRegistryEndpoint(t *testing.T) {
	tests := []struct{ ref, base string }{
		{"alpine", "https://registry-1.docker.io"},
		{"ghcr.io/org/app", "https://ghcr.io"},
		{"registry.example.com:5000/app", "https://registry.example.com:5000"},
		{"localhost/app", "http://localhost"},
		{"localhost:5000/app", "http://localhost:5000"},
		{"127.0.0.1:41234/app", "http://127.0.0.1:41234"},
		{"[::1]:5000/app", "http://[::1]:5000"},
		{"127.0.0.2:5000/app", "https://127.0.0.2:5000"},
		{"localhost.example.com/app", "https://localhost.example.com"},
	}
	for _, tt := range tests {
		ref, err := ParseReference(tt.ref)
		if err != nil {
			t.Fatal(err)
		}
		r := newRegistry(http.DefaultClient, ref)
		if r.base != tt.base {
			t.Errorf("%s: base %q, want %q", tt.ref, r.base, tt.base)
		}
		if want := tt.base + "/v2/" + ref.Path + "/manifests/latest"; r.url("manifests", "latest") != want {
			t.Errorf("%s: url %q, want %q", tt.ref, r.url("manifests", "latest"), want)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	tests := []struct {
		in     string
		scheme string
		params map[string]string
	}{
		{
			`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`,
			"Bearer",
			map[string]string{"realm": "https://auth.docker.io/token", "service": "registry.docker.io", "scope": "repository:library/alpine:pull"},
		},
		{
			`bearer Realm="https://r/t", scope="repository:a:pull,push" , service=svc`,
			"bearer",
			map[string]string{"realm": "https://r/t", "scope": "repository:a:pull,push", "service": "svc"},
		},
		{`Bearer realm="a\"b\\c"`, "Bearer", map[string]string{"realm": `a"b\c`}},
		{`Basic realm="registry"`, "Basic", map[string]string{"realm": "registry"}},
		{`Bearer`, "Bearer", map[string]string{}},
		{``, "", map[string]string{}},
		{`Bearer realm="unterminated`, "Bearer", map[string]string{"realm": "unterminated"}},
	}
	for _, tt := range tests {
		scheme, params := parseChallenge(tt.in)
		if scheme != tt.scheme || !reflect.DeepEqual(params, tt.params) {
			t.Errorf("parseChallenge(%q) = %q %v, want %q %v", tt.in, scheme, params, tt.scheme, tt.params)
		}
	}
}

func TestStatusErrors(t *testing.T) {
	resp := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
	}
	hub, _ := ParseReference("alpine:nope")
	local, _ := ParseReference("localhost:5000/team/app:1")
	tests := []struct {
		ref    Reference
		status int
		body   string
		want   []string
	}{
		{hub, 404, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown","detail":{"Tag":"nope"}}]}`,
			[]string{"manifest for alpine:nope not found: manifest unknown"}},
		{hub, 429, `{"errors":[{"code":"TOOMANYREQUESTS","message":"You have reached your pull rate limit."}]}`,
			[]string{"docker.io: pull rate limit reached (HTTP 429 Too Many Requests)", "You have reached your pull rate limit.", "Docker Hub limits anonymous pulls"}},
		{local, 429, ``, []string{"registry localhost:5000: too many requests (HTTP 429)", "too many requests"}},
		{hub, 401, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required","detail":[{"Type":"repository"}]}]}`,
			[]string{"pull access denied for alpine, repository does not exist or may require authentication: unauthorized: authentication required"}},
		{local, 404, `{"errors":[{"code":"NAME_UNKNOWN","message":"repository name not known to registry"}]}`,
			[]string{"repository localhost:5000/team/app not found: name unknown: repository name not known to registry"}},
		{local, 500, `{"errors":[{"code":"UNKNOWN","message":"a"},{"code":"DENIED"}]}`,
			[]string{"registry localhost:5000: manifest for localhost:5000/team/app:1: HTTP 500: unknown: a; denied"}},
		{local, 502, `<html>bad gateway</html>`, []string{"HTTP 502: bad gateway"}},
	}
	for _, tt := range tests {
		r := newRegistry(http.DefaultClient, tt.ref)
		err := r.statusError(resp(tt.status, tt.body), "manifest for "+tt.ref.Familiar())
		for _, w := range tt.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("status %d %s: error %q does not contain %q", tt.status, tt.body, err, w)
			}
		}
	}
}

func TestIsLocalHost(t *testing.T) {
	for in, want := range map[string]bool{
		"localhost": true, "localhost:5000": true, "LOCALHOST:1": true, "127.0.0.1": true, "127.0.0.1:41234": true,
		"[::1]": true, "[::1]:5000": true, "docker.io": false, "127.0.0.2:5000": false, "10.0.0.1:5000": false,
		"localhost.localdomain": false,
	} {
		if got := isLocalHost(in); got != want {
			t.Errorf("isLocalHost(%q) = %v, want %v", in, got, want)
		}
	}
}
