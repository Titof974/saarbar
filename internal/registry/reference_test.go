package registry

import (
	"errors"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct{ in, name, tag, digest string }{
		{"nginx", "docker.io/library/nginx", "", ""},
		{"nginx:1.27", "docker.io/library/nginx", "1.27", ""},
		{"bitnami/redis", "docker.io/bitnami/redis", "", ""},
		{"docker.io/nginx", "docker.io/library/nginx", "", ""},
		{"index.docker.io/library/nginx", "docker.io/library/nginx", "", ""},
		{"ghcr.io/team/api:v2.1.0", "ghcr.io/team/api", "v2.1.0", ""},
		{"Registry.Example.org:5000/team/api", "registry.example.org:5000/team/api", "", ""},
		{"localhost/app", "localhost/app", "", ""},
		{"ghcr.io/team/api@sha256:" + sixtyFour, "ghcr.io/team/api", "", "sha256:" + sixtyFour},
	} {
		ref, err := Parse(c.in)
		if err != nil || ref.Name() != c.name || ref.Tag != c.tag || ref.Digest != c.digest {
			t.Errorf("Parse(%q) = %+v, %v", c.in, ref, err)
		}
		if again, err := Parse(ref.String()); err != nil || again != ref {
			t.Errorf("Parse(%q) again = %+v, %v", ref.String(), again, err)
		}
	}
	for _, in := range []string{"", "https://ghcr.io/team/api", "ghcr.io/Team/api", "nginx:bad tag",
		"nginx@sha256:short", "nginx:1@sha256:" + sixtyFour, "bad_host!.io/x"} {
		if _, err := Parse(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q): %v", in, err)
		}
	}
}

const sixtyFour = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestAt(t *testing.T) {
	ref, _ := Parse("ghcr.io/team/api:1.0")
	if at := ref.At("sha256:" + sixtyFour); at.Tag != "" || at.Digest == "" || at.version() != at.Digest {
		t.Errorf("at a digest = %+v", at)
	}
	if at := ref.At("2.0"); at.Tag != "2.0" || at.Digest != "" {
		t.Errorf("at a tag = %+v", at)
	}
	if (Reference{Host: DockerHub, Repository: "library/nginx"}).version() != "latest" {
		t.Error("no version is not latest")
	}
	if apiHost(DockerHub) != "registry-1.docker.io" || apiHost("ghcr.io") != "ghcr.io" {
		t.Error("api hosts")
	}
}

func TestParsePlatform(t *testing.T) {
	for in, want := range map[string]Platform{"linux/amd64": {"linux", "amd64", ""},
		"linux/arm/v7": {"linux", "arm", "v7"}} {
		if p, err := ParsePlatform(in); err != nil || p != want || p.String() != in {
			t.Errorf("ParsePlatform(%q) = %+v, %v", in, p, err)
		}
	}
	for _, in := range []string{"linux", "linux/amd64/v1/x", "Linux/amd64", "linux/"} {
		if _, err := ParsePlatform(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParsePlatform(%q): %v", in, err)
		}
	}
}

func TestParseHost(t *testing.T) {
	for in, want := range map[string]string{"ghcr.io": "ghcr.io", "https://Registry.Example.org:5000/": "registry.example.org:5000",
		"index.docker.io": "docker.io", "registry-1.docker.io": "docker.io", "docker.io": "docker.io"} {
		if host, err := ParseHost(in); err != nil || host != want {
			t.Errorf("ParseHost(%q) = %q, %v", in, host, err)
		}
	}
	for _, in := range []string{"", "ghcr.io/team", "a b"} {
		if _, err := ParseHost(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseHost(%q): %v", in, err)
		}
	}
}
