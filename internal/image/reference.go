package image

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Docker's reference normalisation (github.com/distribution/reference).
const (
	defaultDomain       = "docker.io"
	legacyDefaultDomain = "index.docker.io"
	officialRepoPrefix  = "library/"
	defaultTag          = "latest"
	// maxNameLength bounds Domain/Path, like Docker.
	maxNameLength = 255
)

var (
	// domainRe matches host[:port]: DNS-like names, IPv4 addresses or a
	// bracketed IPv6 address.
	domainRe = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*|\[[a-fA-F0-9:]+\])(?::[0-9]+)?$`)
	// pathComponentRe matches one repository path component.
	pathComponentRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	tagRe           = regexp.MustCompile(`^[\w][\w.-]{0,127}$`)
	digestRe        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	imageIDRe       = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// validDigest reports whether d is "sha256:" followed by 64 lowercase hex
// digits. Digests become file names, so nothing else is accepted.
func validDigest(d string) bool { return digestRe.MatchString(d) }

func parseReference(s string) (Reference, error) {
	invalid := func(format string, a ...any) (Reference, error) {
		return Reference{}, fmt.Errorf("invalid reference format %q: %s", s, fmt.Sprintf(format, a...))
	}
	if s == "" {
		return Reference{}, errors.New("invalid reference format: empty reference")
	}
	if imageIDRe.MatchString(s) {
		return invalid("a 64-character hexadecimal string is an image ID, not a repository name")
	}

	var r Reference
	name := s
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name, r.Digest = name[:i], name[i+1:]
		if algo, _, ok := strings.Cut(r.Digest, ":"); ok && algo != "sha256" {
			return invalid("unsupported digest algorithm %q (only sha256)", algo)
		}
		if !validDigest(r.Digest) {
			return invalid("invalid digest %q, want sha256:<64 lowercase hex digits>", r.Digest)
		}
	}
	// A tag follows the last ":" after the last "/" ("localhost:5000/app:1").
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, r.Tag = name[:i], name[i+1:]
		if !tagRe.MatchString(r.Tag) {
			return invalid("invalid tag %q", r.Tag)
		}
	}
	if name == "" {
		return invalid("missing repository name")
	}
	if len(name) > maxNameLength {
		return invalid("repository name longer than %d characters", maxNameLength)
	}

	domain, path := splitDomain(name)
	if !domainRe.MatchString(domain) {
		return invalid("invalid registry %q", domain)
	}
	if strings.ToLower(path) != path {
		return invalid("repository name %q must be lowercase", path)
	}
	for _, c := range strings.Split(path, "/") {
		if !pathComponentRe.MatchString(c) {
			return invalid("invalid repository path component %q", c)
		}
	}
	if domain == legacyDefaultDomain {
		domain = defaultDomain
	}
	if domain == defaultDomain && !strings.Contains(path, "/") {
		path = officialRepoPrefix + path
	}
	if r.Tag == "" && r.Digest == "" {
		r.Tag = defaultTag
	}
	r.Domain, r.Path = domain, path
	return r, nil
}

// splitDomain splits name into registry and repository path. The first
// component is a registry if it looks like a host: it contains "." or ":",
// is "localhost", or has upper-case letters (Docker's rule).
func splitDomain(name string) (domain, path string) {
	first, rest, ok := strings.Cut(name, "/")
	if !ok {
		return defaultDomain, name
	}
	if strings.ContainsAny(first, ".:") || first == "localhost" || strings.ToLower(first) != first {
		return first, rest
	}
	return defaultDomain, name
}

// familiarName is the repository as Docker prints it: "alpine" for
// docker.io/library/alpine, "user/app" for docker.io/user/app.
func (r Reference) familiarName() string {
	if r.Domain != defaultDomain {
		return r.Repository()
	}
	if rest, ok := strings.CutPrefix(r.Path, officialRepoPrefix); ok && !strings.Contains(rest, "/") {
		return rest
	}
	return r.Path
}

// suffix is ":tag", "@digest" or ":tag@digest".
func (r Reference) suffix() string {
	s := ""
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
