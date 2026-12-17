// Package registry reads container images from a registry by the OCI distribution API: the
// tags of an image, the manifest a tag or a digest names for a platform, and the image
// itself, written as the tarball `docker save` makes, which the scanner reads.  It needs no
// Docker daemon, and reaches registries over HTTPS alone.
package registry

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// DockerHub is the host an image named without one is on, and the host its API answers at.
const (
	DockerHub    = "docker.io"
	dockerHubAPI = "registry-1.docker.io"
)

// ErrInvalid is a reference, a tag or a digest refused for its form.
var ErrInvalid = errors.New("invalid")

// Reference names an image: the registry it is on, its repository there, and at most one of
// a tag and a digest.
type Reference struct {
	// Host is the registry as written, with its port: docker.io for Docker Hub.
	Host string
	// Repository is the image's path on the registry: library/nginx, team/api.
	Repository string
	Tag        string
	Digest     string
	// Project is the project the image is read for, store.Unassigned's zero for what is in
	// none: only a login given to it is used, so that a person of one project does not have
	// another's private image read with a login an admin kept for that one.
	Project int64
}

var (
	// The grammar of the distribution reference, its path components lowercase.
	component = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	hostname  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
	tagForm   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	// Only SHA-256 is accepted: it is what every registry names content by.
	digestForm = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// ValidTag reports whether a registry takes a name for a tag.
func ValidTag(tag string) bool { return tagForm.MatchString(tag) }

// ValidDigest reports whether a digest is a SHA-256 one, as a registry names content.
func ValidDigest(digest string) bool { return digestForm.MatchString(digest) }

// Parse reads an image reference as docker does: a first component holding a dot or a
// colon, or localhost, is the registry, Docker Hub otherwise, where an image of one
// component is an official one, under library/.  A scheme is refused: the registry is
// always reached over HTTPS.
func Parse(s string) (Reference, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Reference{}, fmt.Errorf("%w: no image is named", ErrInvalid)
	}
	if strings.Contains(s, "://") {
		return Reference{}, fmt.Errorf("%w: %q: name the image without a scheme, as registry.example.org/team/api", ErrInvalid, s)
	}
	var ref Reference
	if name, digest, ok := strings.Cut(s, "@"); ok {
		if !ValidDigest(digest) {
			return Reference{}, fmt.Errorf("%w: %q is not a sha256 digest", ErrInvalid, digest)
		}
		s, ref.Digest = name, digest
	}
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		s, ref.Tag = s[:i], s[i+1:]
		if !ValidTag(ref.Tag) {
			return Reference{}, fmt.Errorf("%w: %q is not a tag", ErrInvalid, ref.Tag)
		}
	}
	if ref.Tag != "" && ref.Digest != "" {
		// Docker pulls by the digest and ignores the tag; a watch would not know which was meant.
		return Reference{}, fmt.Errorf("%w: name a tag or a digest, not both", ErrInvalid)
	}
	first, rest, ok := strings.Cut(s, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !hostname.MatchString(first) {
			return Reference{}, fmt.Errorf("%w: %q is not a registry's host", ErrInvalid, first)
		}
		ref.Host, ref.Repository = strings.ToLower(first), rest
	} else {
		ref.Host, ref.Repository = DockerHub, s
	}
	if ref.Host == DockerHub || ref.Host == "index.docker.io" || ref.Host == dockerHubAPI {
		ref.Host = DockerHub
		if !strings.Contains(ref.Repository, "/") {
			ref.Repository = "library/" + ref.Repository
		}
	}
	if len(ref.Repository) > 255 {
		return Reference{}, fmt.Errorf("%w: the image's path is longer than 255 characters", ErrInvalid)
	}
	for _, c := range strings.Split(ref.Repository, "/") {
		if !component.MatchString(c) {
			return Reference{}, fmt.Errorf("%w: %q is not an image's path: lowercase letters, digits and . _ - between slashes",
				ErrInvalid, ref.Repository)
		}
	}
	return ref, nil
}

// ParseHost reads a registry's host as a login is kept for it: as a reference names it,
// Docker Hub's under any of its names being docker.io.
func ParseHost(s string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(s))
	host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
	host = strings.TrimSuffix(host, "/")
	if !hostname.MatchString(host) {
		return "", fmt.Errorf("%w: %q is not a registry's host, as ghcr.io or registry.example.org:5000", ErrInvalid, s)
	}
	if host == "index.docker.io" || host == dockerHubAPI || host == "hub.docker.com" {
		host = DockerHub
	}
	return host, nil
}

// Name is the image without its tag or digest, as Parse reads it back: Docker Hub's
// official images are written in full, docker.io/library/nginx.
func (r Reference) Name() string { return r.Host + "/" + r.Repository }

// String is the reference in full, with its tag or digest.
func (r Reference) String() string {
	switch {
	case r.Digest != "":
		return r.Name() + "@" + r.Digest
	case r.Tag != "":
		return r.Name() + ":" + r.Tag
	}
	return r.Name()
}

// At is the image at a tag or a digest, whichever the version given is.
func (r Reference) At(version string) Reference {
	r.Tag, r.Digest = "", ""
	if ValidDigest(version) {
		r.Digest = version
	} else {
		r.Tag = version
	}
	return r
}

// version is what the manifests are asked for by: the digest, else the tag, else latest.
func (r Reference) version() string {
	switch {
	case r.Digest != "":
		return r.Digest
	case r.Tag != "":
		return r.Tag
	}
	return "latest"
}

// apiHost is where the registry's API answers: Docker Hub's is not docker.io.
func apiHost(host string) string {
	if host == DockerHub {
		return dockerHubAPI
	}
	return host
}

// Platform is what a multi-platform image is read for.
type Platform struct{ OS, Architecture, Variant string }

// DefaultPlatform is the platform an image is read for when none is named.
const DefaultPlatform = "linux/amd64"

// ParsePlatform reads os/architecture[/variant], as linux/arm64 or linux/arm/v7.
func ParsePlatform(s string) (Platform, error) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if len(parts) < 2 || len(parts) > 3 {
		return Platform{}, fmt.Errorf("%w: %q is not a platform: os/architecture, as linux/amd64", ErrInvalid, s)
	}
	for _, p := range parts {
		if !component.MatchString(p) {
			return Platform{}, fmt.Errorf("%w: %q is not a platform: os/architecture, as linux/amd64", ErrInvalid, s)
		}
	}
	p := Platform{OS: parts[0], Architecture: parts[1]}
	if len(parts) == 3 {
		p.Variant = parts[2]
	}
	return p, nil
}

func (p Platform) String() string {
	s := p.OS + "/" + p.Architecture
	if p.Variant != "" {
		s += "/" + p.Variant
	}
	return s
}
