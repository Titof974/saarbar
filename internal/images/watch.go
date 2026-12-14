package images

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/store"
)

// MaxFollowed bounds the tags a watch of every tag, or of a pattern, follows: the highest
// versions, a branch each, checked on every period.
const MaxFollowed = 50

// subjectName is what the dashboard may call an image, as it may an SBOM subject.
var subjectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// Input is a watch as the dashboard sends it.
type Input struct {
	// Image is the image, with no tag; a tag or a digest given here is the one followed,
	// when the mode is left out.
	Image    string `json:"image"`
	Mode     string `json:"mode"`
	Pattern  string `json:"pattern"`
	Platform string `json:"platform"`
}

// Watch checks a watch given under a name, and returns it as the store keeps it.
func (in Input) Watch(name string) (store.ImageWatch, error) {
	if !subjectName.MatchString(name) {
		return store.ImageWatch{}, fmt.Errorf("%w: %q is not a name: at most 100 letters, digits, . _ and -, "+
			"starting with a letter or a digit", ErrInvalid, name)
	}
	ref, err := registry.Parse(in.Image)
	if err != nil {
		return store.ImageWatch{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	mode, pattern := in.Mode, strings.TrimSpace(in.Pattern)
	switch {
	case mode == "" && ref.Digest != "":
		mode, pattern = store.WatchDigest, ref.Digest
	case mode == "" && ref.Tag != "":
		mode, pattern = store.WatchTag, ref.Tag
	case ref.Tag != "" || ref.Digest != "":
		return store.ImageWatch{}, fmt.Errorf("%w: name the image without a tag or a digest, and give the tag or "+
			"the digest followed apart", ErrInvalid)
	}
	switch mode {
	case store.WatchAll:
		pattern = ""
	case store.WatchPattern:
		if pattern == "" {
			return store.ImageWatch{}, fmt.Errorf("%w: give the regular expression the tags are to match", ErrInvalid)
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return store.ImageWatch{}, fmt.Errorf("%w: the regular expression: %w", ErrInvalid, err)
		}
	case store.WatchTag:
		if !registry.ValidTag(pattern) {
			return store.ImageWatch{}, fmt.Errorf("%w: %q is not a tag", ErrInvalid, pattern)
		}
	case store.WatchDigest:
		if !registry.ValidDigest(pattern) {
			return store.ImageWatch{}, fmt.Errorf("%w: %q is not a digest: sha256: and 64 hexadecimal digits", ErrInvalid, pattern)
		}
	default:
		return store.ImageWatch{}, fmt.Errorf("%w: the mode %q is none of %s", ErrInvalid, mode,
			strings.Join(store.WatchModes, ", "))
	}
	platform, err := registry.ParsePlatform(cmp.Or(in.Platform, registry.DefaultPlatform))
	if err != nil {
		return store.ImageWatch{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	ref.Tag, ref.Digest = "", ""
	return store.ImageWatch{Repository: name, Reference: ref.Name(), Mode: mode, Pattern: pattern,
		Platform: platform.String()}, nil
}

// Select chooses the tags a watch of every tag, or of a pattern, follows among those the
// registry lists: those matching, at most MaxFollowed, the highest versions first.  It says
// what it left out.
func Select(w store.ImageWatch, tags []string, truncated bool) ([]string, string, error) {
	var matching []string
	switch w.Mode {
	case store.WatchAll:
		matching = slices.Clone(tags)
	case store.WatchPattern:
		re, err := regexp.Compile(w.Pattern)
		if err != nil {
			return nil, "", fmt.Errorf("the regular expression: %w", err)
		}
		for _, t := range tags {
			if re.MatchString(t) {
				matching = append(matching, t)
			}
		}
	default:
		return nil, "", fmt.Errorf("a watch of mode %s follows no tags listed", w.Mode)
	}
	slices.SortFunc(matching, func(a, b string) int { return compareVersions(b, a) })
	matching = slices.Compact(matching)
	var note string
	if len(matching) > MaxFollowed {
		note = fmt.Sprintf("%d tags match: the %d highest are followed", len(matching), MaxFollowed)
		matching = matching[:MaxFollowed]
	}
	if truncated {
		note = strings.TrimPrefix(note+"; ", "; ") + fmt.Sprintf("the registry lists more than %d tags, and only those "+
			"were read", registry.MaxListed)
	}
	return matching, note, nil
}

// compareVersions orders tags as versions: their runs of digits as numbers, the rest as
// text, so that 1.10 comes after 1.9.  A tag that goes on where another ends comes after it.
func compareVersions(a, b string) int {
	for a != "" && b != "" {
		ra, rest := chunk(a)
		rb, other := chunk(b)
		if c := compareChunks(ra, rb); c != 0 {
			return c
		}
		a, b = rest, other
	}
	return cmp.Compare(len(a), len(b))
}

// chunk splits off the leading run of digits, or of anything else.
func chunk(s string) (string, string) {
	digits := unicode.IsDigit(rune(s[0]))
	i := strings.IndexFunc(s, func(r rune) bool { return unicode.IsDigit(r) != digits })
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func compareChunks(a, b string) int {
	na, errA := strconv.ParseUint(a, 10, 64)
	nb, errB := strconv.ParseUint(b, 10, 64)
	switch {
	case errA == nil && errB == nil:
		return cmp.Compare(na, nb)
	case errA == nil:
		// A number is a higher version than a word: 2 after rc.
		return 1
	case errB == nil:
		return -1
	}
	return strings.Compare(a, b)
}
