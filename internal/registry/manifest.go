package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// The manifests' media types: an index lists an image per platform, a manifest is one.
const (
	mediaOCIIndex     = "application/vnd.oci.image.index.v1+json"
	mediaDockerList   = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaOCIManifest  = "application/vnd.oci.image.manifest.v1+json"
	mediaDockerSchema = "application/vnd.docker.distribution.manifest.v2+json"
)

var manifestTypes = []string{mediaOCIIndex, mediaDockerList, mediaOCIManifest, mediaDockerSchema}

// maxManifest bounds what is read of a manifest: real ones are a few kilobytes.
const maxManifest = 4 << 20

// Descriptor is a blob a manifest names.
type Descriptor struct {
	MediaType string    `json:"mediaType"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Platform  *platform `json:"platform,omitempty"`
}

type platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

type manifest struct {
	MediaType string       `json:"mediaType"`
	Config    Descriptor   `json:"config"`
	Layers    []Descriptor `json:"layers"`
	Manifests []Descriptor `json:"manifests"`
}

// Image is an image as a tag or a digest names it for a platform.
type Image struct {
	Reference Reference
	// Digest is what the tag or the digest asked for resolves to, an index's for a
	// multi-platform image: what a registry and `docker pull` show.
	Digest string
	// Platform is the platform read, and Manifest the digest of its image's own manifest.
	Platform Platform
	Manifest string
	Config   Descriptor
	Layers   []Descriptor
}

// Size is how many bytes the image's blobs weigh, compressed.  A sum past the largest int64
// is that, rather than the negative number it would wrap to, so that a manifest naming huge
// layers is too large rather than light enough to pull.
func (im Image) Size() int64 {
	n := im.Config.Size
	for _, l := range im.Layers {
		if l.Size > math.MaxInt64-n {
			return math.MaxInt64
		}
		n += l.Size
	}
	return n
}

// Digest asks which digest a tag points to now, or whether the registry holds a digest,
// without reading the manifest: a HEAD, which Docker Hub does not count against its limit on
// pulls.
func (c *Client) Digest(ctx context.Context, ref Reference) (string, error) {
	res, err := c.get(ctx, ref, http.MethodHead, manifestPath(ref, ref.version()), manifestTypes...)
	if err != nil {
		return "", err
	}
	drain(res)
	digest := res.Header.Get("Docker-Content-Digest")
	if ref.Digest != "" {
		return ref.Digest, nil
	}
	if !ValidDigest(digest) {
		// A registry that does not say has its manifest read, whose digest is computed.
		_, digest, _, err = c.manifest(ctx, ref, ref.version())
	}
	return digest, err
}

// Resolve reads the image a reference names, for a platform: an index is followed to the
// platform's manifest.
func (c *Client) Resolve(ctx context.Context, ref Reference, p Platform) (Image, error) {
	m, digest, mediaType, err := c.manifest(ctx, ref, ref.version())
	if err != nil {
		return Image{}, err
	}
	im := Image{Reference: ref, Digest: digest, Platform: p, Manifest: digest}
	if mediaType == mediaOCIIndex || mediaType == mediaDockerList {
		chosen, ok := choose(m.Manifests, p)
		if !ok {
			return Image{}, fmt.Errorf("%s has no image for %s: it has %s", ref.String(), p, platforms(m.Manifests))
		}
		if m, _, mediaType, err = c.manifest(ctx, ref, chosen.Digest); err != nil {
			return Image{}, err
		}
		im.Manifest = chosen.Digest
	}
	if mediaType != mediaOCIManifest && mediaType != mediaDockerSchema {
		return Image{}, fmt.Errorf("%s is a %s, which is no image the server reads", ref.String(), mediaType)
	}
	if !ValidDigest(m.Config.Digest) {
		return Image{}, fmt.Errorf("%s names no configuration", ref.String())
	}
	// A negative size would make the other blobs look lighter than they are, and the image
	// pass a bound it does not.
	if m.Config.Size < 0 {
		return Image{}, fmt.Errorf("%s gives its configuration a negative size", ref.String())
	}
	for _, l := range m.Layers {
		if !ValidDigest(l.Digest) {
			return Image{}, fmt.Errorf("%s names a layer by %q, which is no sha256 digest", ref.String(), l.Digest)
		}
		if l.Size < 0 {
			return Image{}, fmt.Errorf("%s gives layer %s a negative size", ref.String(), l.Digest)
		}
	}
	im.Config, im.Layers = m.Config, m.Layers
	return im, nil
}

func manifestPath(ref Reference, version string) string {
	return "/v2/" + ref.Repository + "/manifests/" + url.PathEscape(version)
}

// manifest reads a manifest by tag or digest, and returns it with its digest, checked
// against the one asked for, and its media type.
func (c *Client) manifest(ctx context.Context, ref Reference, version string) (manifest, string, string, error) {
	res, err := c.get(ctx, ref, http.MethodGet, manifestPath(ref, version), manifestTypes...)
	if err != nil {
		return manifest{}, "", "", err
	}
	defer drain(res)
	body, err := io.ReadAll(io.LimitReader(res.Body, maxManifest+1))
	if err != nil {
		return manifest{}, "", "", fmt.Errorf("reading the manifest of %s: %w", ref.String(), err)
	}
	if len(body) > maxManifest {
		return manifest{}, "", "", fmt.Errorf("the manifest of %s is larger than %d bytes", ref.String(), maxManifest)
	}
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if ValidDigest(version) && digest != version {
		return manifest{}, "", "", fmt.Errorf("the registry answered %s for %s with another manifest", ref.Name(), version)
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return manifest{}, "", "", fmt.Errorf("reading the manifest of %s: %w", ref.String(), err)
	}
	mediaType := m.MediaType
	if mediaType == "" {
		// An OCI manifest may leave its type out; the header says it, else its fields do.
		mediaType, _, _ = strings.Cut(res.Header.Get("Content-Type"), ";")
		if !slices.Contains(manifestTypes, mediaType) {
			mediaType = mediaOCIManifest
			if len(m.Manifests) > 0 {
				mediaType = mediaOCIIndex
			}
		}
	}
	return m, digest, mediaType, nil
}

// choose picks the platform's image from an index: its variant if named, else the first of
// its architecture.  Attestations, which BuildKit lists as unknown/unknown, are never one.
func choose(manifests []Descriptor, p Platform) (Descriptor, bool) {
	var fallback *Descriptor
	for i, d := range manifests {
		if d.Platform == nil || d.Platform.OS != p.OS || d.Platform.Architecture != p.Architecture {
			continue
		}
		if d.Platform.Variant == p.Variant {
			return d, true
		}
		if fallback == nil && p.Variant == "" {
			fallback = &manifests[i]
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return Descriptor{}, false
}

func platforms(manifests []Descriptor) string {
	var names []string
	for _, d := range manifests {
		if d.Platform != nil && d.Platform.OS != "unknown" {
			p := Platform{OS: d.Platform.OS, Architecture: d.Platform.Architecture, Variant: d.Platform.Variant}
			names = append(names, p.String())
		}
	}
	if len(names) == 0 {
		return "none named"
	}
	return strings.Join(names, ", ")
}
