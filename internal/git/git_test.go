package git

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// origin builds a repository with a main branch and a feature/x branch whose contents
// differ, and returns its path.
func origin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "--quiet", "--initial-branch", "main")
	write("main.txt", "on main")
	git("add", ".")
	git("commit", "--quiet", "-m", "main")
	git("checkout", "--quiet", "-b", "feature/x")
	write("feature.txt", "on feature")
	git("add", ".")
	git("commit", "--quiet", "-m", "feature")
	git("checkout", "--quiet", "main")
	return dir
}

func head(t *testing.T, dir, ref string) string {
	t.Helper()
	cmd := exec.Command("git", "rev-parse", ref)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestCheckoutDirectoryNames(t *testing.T) {
	long := strings.Repeat("x", 300)
	hashedLike := "feature-0123456789abcdef"

	// A plain name is its own directory, which keeps the checkouts of most branches where
	// they have always been.
	for _, keep := range []string{"main", "a_b", "release-1.2", strings.Repeat("y", 200)} {
		if got := checkoutDir(keep); got != keep {
			t.Errorf("%q takes the directory %q", keep, got)
		}
	}

	// Anything else carries a hash of the whole name.
	for _, name := range []string{"a/b", "Main", "MAIN", long, long + "z", strings.Repeat("y", 201),
		hashedLike, "feature/x", `back\slash`, "é/" + strings.Repeat("é", 200), ".", ".."} {
		got := checkoutDir(name)
		if got == name {
			t.Errorf("%q kept its name", name)
		}
		if !hashed.MatchString(got) {
			t.Errorf("%q takes %q, which ends in no hash", name, got)
		}
		if len(got) > 255 {
			t.Errorf("%q takes a directory of %d bytes", name, len(got))
		}
		if filepath.Base(got) != got || !utf8.ValidString(got) {
			t.Errorf("%q takes %q, not one valid path element", name, got)
		}
	}

	// No two names give one directory, on a file system that ignores case either.
	names := []string{"a/b", "a_b", "a-b", "Main", "MAIN", "main", long, long + "z", hashedLike,
		checkoutDir("feature/x"), "feature/x", "feature_x"}
	seen := map[string]string{}
	for _, name := range names {
		dir := strings.ToLower(checkoutDir(name))
		if other, taken := seen[dir]; taken {
			t.Errorf("%q and %q share the directory %q", name, other, dir)
		}
		seen[dir] = name
	}
}

// Two such branches of one repository used to share a checkout: each fetch replaced the
// other's tree, and removing one took the other with it.
func TestBranchesWithLikeNamesHaveTheirOwnCheckouts(t *testing.T) {
	src := origin(t)
	cmd := exec.Command("git", "branch", "feature_x", "main")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git branch: %v: %s", err, out)
	}
	root := t.TempDir()
	ctx := context.Background()

	slash, err := Fetch(ctx, root, "p", src, "feature/x", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	underscore, err := Fetch(ctx, root, "p", src, "feature_x", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if slash.Dir == underscore.Dir {
		t.Fatalf("both are checked out in %s", slash.Dir)
	}
	if _, err := os.Stat(filepath.Join(slash.Dir, "feature.txt")); err != nil {
		t.Errorf("feature/x lost its tree: %v", err)
	}
	if _, err := os.Stat(filepath.Join(underscore.Dir, "feature.txt")); err == nil {
		t.Error("feature_x holds the tree of feature/x")
	}

	if err := RemoveBranch(root, "p", "feature_x"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(underscore.Dir); !os.IsNotExist(err) {
		t.Errorf("the removed branch's checkout is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(slash.Dir, "feature.txt")); err != nil {
		t.Errorf("removing feature_x took feature/x with it: %v", err)
	}
}

// branchAt adds a branch to the repository at dir, at the tip of main.
func branchAt(t *testing.T, dir, name string) {
	t.Helper()
	cmd := exec.Command("git", "branch", name, "main")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git branch: %v: %s", err, out)
	}
}

// Sanitizing feature/x gives feature_x, the directory of another branch, so that removing
// by the sanitized name took that branch's checkout and left its own behind.
func TestRemoveBranchTakesItsOwnCheckoutAlone(t *testing.T) {
	src := origin(t)
	branchAt(t, src, "feature_x")
	root := t.TempDir()
	ctx := context.Background()

	slash, err := Fetch(ctx, root, "p", src, "feature/x", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	underscore, err := Fetch(ctx, root, "p", src, "feature_x", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}

	if err := RemoveBranch(root, "p", "feature/x"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(slash.Dir); !os.IsNotExist(err) {
		t.Errorf("the checkout of feature/x is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(underscore.Dir, "main.txt")); err != nil {
		t.Errorf("removing feature/x took feature_x with it: %v", err)
	}
}

// An uppercase name carries a hash in its directory, so its plain name finds nothing to
// remove.
func TestRemoveBranchFindsAnUppercaseName(t *testing.T) {
	src := origin(t)
	branchAt(t, src, "Release")
	root := t.TempDir()

	co, err := Fetch(context.Background(), root, "p", src, "Release", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if err := RemoveBranch(root, "p", "Release"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(co.Dir); !os.IsNotExist(err) {
		t.Errorf("the checkout of Release is still there: %v", err)
	}
}

func TestFetchClonesAndUpdates(t *testing.T) {
	src := origin(t)
	root := t.TempDir()
	ctx := context.Background()

	co, err := Fetch(ctx, root, "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if co.Commit != head(t, src, "main") {
		t.Errorf("commit = %s, want %s", co.Commit, head(t, src, "main"))
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "main.txt")); err != nil {
		t.Errorf("main.txt not checked out: %v", err)
	}

	// A second call on an existing checkout picks up a new commit.
	cmd := exec.Command("git", "commit", "--quiet", "--allow-empty", "-m", "second")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	again, err := Fetch(ctx, root, "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if again.Dir != co.Dir {
		t.Errorf("checkout moved from %s to %s", co.Dir, again.Dir)
	}
	if again.Commit != head(t, src, "main") || again.Commit == co.Commit {
		t.Errorf("commit = %s, want the new tip %s", again.Commit, head(t, src, "main"))
	}
}

func TestFetchSeparatesBranches(t *testing.T) {
	src := origin(t)
	root := t.TempDir()
	ctx := context.Background()

	main, err := Fetch(ctx, root, "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	feature, err := Fetch(ctx, root, "p", src, "feature/x", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if feature.Dir == main.Dir {
		t.Fatal("both branches share a checkout")
	}
	if strings.Contains(filepath.Base(feature.Dir), "/") {
		t.Errorf("branch directory %q nests", feature.Dir)
	}
	if _, err := os.Stat(filepath.Join(feature.Dir, "feature.txt")); err != nil {
		t.Errorf("feature.txt not checked out: %v", err)
	}
	if _, err := os.Stat(filepath.Join(main.Dir, "feature.txt")); err == nil {
		t.Error("feature.txt leaked into the main checkout")
	}
}

func TestFetchCleansUntracked(t *testing.T) {
	src := origin(t)
	root := t.TempDir()
	ctx := context.Background()
	co, err := Fetch(ctx, root, "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(co.Dir, "package-lock.json")
	if err := os.WriteFile(stray, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(ctx, root, "p", src, "main", "", Auth{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stray); err == nil {
		t.Error("an untracked file survived the fetch and would be scanned")
	}
}

func TestFetchReportsMissingBranch(t *testing.T) {
	src := origin(t)
	_, err := Fetch(context.Background(), t.TempDir(), "p", src, "nope", "", Auth{})
	if err == nil {
		t.Fatal("fetching an absent branch succeeded")
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Errorf("error = %v, want it to name the branch", err)
	}
}

func TestFetchNamesTagsOnTheCommit(t *testing.T) {
	src := origin(t)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	// A lightweight and an annotated tag on the branch tip, and one elsewhere.
	git("tag", "v1.0.0")
	git("tag", "-a", "release-1", "-m", "release one")
	git("checkout", "--quiet", "feature/x")
	git("tag", "on-another-branch")
	git("checkout", "--quiet", "main")

	co, err := Fetch(context.Background(), t.TempDir(), "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if len(co.Tags) != 2 {
		t.Fatalf("tags = %v, want the two on the tip", co.Tags)
	}
	// Sorted, so an annotated tag resolved through its tag object is named too.
	if co.Tags[0] != "release-1" || co.Tags[1] != "v1.0.0" {
		t.Errorf("tags = %v", co.Tags)
	}
}

func TestFetchWithoutTags(t *testing.T) {
	src := origin(t)
	co, err := Fetch(context.Background(), t.TempDir(), "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if len(co.Tags) != 0 {
		t.Errorf("tags = %v, want none", co.Tags)
	}
}

func TestFetchChecksOutTheCommitAsked(t *testing.T) {
	src := origin(t)
	root := t.TempDir()
	ctx := context.Background()
	first := head(t, src, "main")

	// The branch moves on after the commit a request named.
	cmd := exec.Command("git", "commit", "--quiet", "--allow-empty", "-m", "later")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	moved := head(t, src, "main")
	if moved == first {
		t.Fatal("the branch did not move")
	}

	co, err := Fetch(ctx, root, "p", src, "main", first, Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if co.Commit != first {
		t.Errorf("checked out %s, want the commit asked for %s", co.Commit, first)
	}
	// Without one, the tip is what gets checked out.
	tip, err := Fetch(ctx, root, "p", src, "main", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if tip.Commit != moved {
		t.Errorf("checked out %s, want the tip %s", tip.Commit, moved)
	}
}

func TestFetchRefusesACommitThatIsNotThere(t *testing.T) {
	src := origin(t)
	absent := "0000000000000000000000000000000000000000"
	_, err := Fetch(context.Background(), t.TempDir(), "p", src, "main", absent, Auth{})
	if err == nil {
		t.Fatal("checked out a commit the remote does not have")
	}
}

// TestFetchTakesTheCommitOverTheBranch records what a remote serving any commit does: the
// commit is what gets checked out, and the branch says where the caller places it rather
// than being checked to contain it.  Verifying that would cost the history a shallow fetch
// exists to avoid.
func TestFetchTakesTheCommitOverTheBranch(t *testing.T) {
	src := origin(t)
	other := head(t, src, "feature/x")
	co, err := Fetch(context.Background(), t.TempDir(), "p", src, "main", other, Auth{})
	if err != nil {
		t.Skipf("this remote will not serve a commit by name: %v", err)
	}
	if co.Commit != other {
		t.Errorf("checked out %s, want %s", co.Commit, other)
	}
}

func TestTokenGoesToGitHubOnly(t *testing.T) {
	ctx := context.Background()
	co, err := Fetch(ctx, t.TempDir(), "p", origin(t), "main", "", Auth{GitHubToken: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	header := func(remote string) string {
		// --get-urlmatch exits 1 when nothing applies to the address.
		out, _ := output(ctx, co.Dir, githubAuth("s3cret"), "config", "--get-urlmatch", "http.extraheader", remote)
		return out
	}
	if got := header("https://github.com/acme/widgets.git"); got != "Authorization: Basic eC1hY2Nlc3MtdG9rZW46czNjcmV0" {
		t.Errorf("header for github.com = %q", got)
	}
	for _, remote := range []string{"https://gitlab.com/acme/widgets.git", "https://github.com.evil.example/x.git",
		"http://github.com/acme/widgets.git"} {
		if got := header(remote); got != "" {
			t.Errorf("header for %s = %q", remote, got)
		}
	}
	config, err := os.ReadFile(filepath.Join(co.Dir, ".git", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(config), "eC1hY2Nlc3MtdG9rZW46czNjcmV0") || strings.Contains(string(config), "s3cret") {
		t.Errorf("the token was written into the checkout's configuration:\n%s", config)
	}
}

// A branch that starts with a dash is a name to git, never an option: --upload-pack would
// otherwise run a command of the caller's choosing on a local or file:// remote.
func TestFetchReadsABranchAsAName(t *testing.T) {
	src := origin(t)
	marker := filepath.Join(t.TempDir(), "ran")
	_, err := Fetch(context.Background(), t.TempDir(), "p", src, "--upload-pack=touch "+marker, "", Auth{})
	if err == nil {
		t.Error("fetching a branch named like an option succeeded")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Error("git ran the command the branch named")
	}
}

// A tag is fetched by its ref into the checkout of its name, even where a branch carries the
// same name, and an annotated tag checks out the commit it points to.
func TestFetchRefTakesTheTagOverABranchOfItsName(t *testing.T) {
	src := origin(t)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("tag", "-a", "v1.0.0", "-m", "one")
	git("branch", "v1.0.0", "feature/x")
	root := t.TempDir()
	co, err := FetchRef(context.Background(), root, "p", src, "v1.0.0", "refs/tags/v1.0.0", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if want := head(t, src, "main"); co.Commit != want {
		t.Errorf("commit = %s, want the tag's %s", co.Commit, want)
	}
	if co.Dir != filepath.Join(root, "p", "v1.0.0") {
		t.Errorf("dir = %s, want the checkout of the name", co.Dir)
	}
	if _, err := os.Stat(filepath.Join(co.Dir, "feature.txt")); err == nil {
		t.Error("the branch of the tag's name was checked out")
	}
}

// A branch is fetched at its own tip where a tag carries the same name, and so it is when the
// remote refuses the commit asked for and the branch is read instead.
func TestFetchTakesTheBranchOverATagOfItsName(t *testing.T) {
	src := origin(t)
	for _, args := range [][]string{{"tag", "v1.0.0", "main"}, {"branch", "v1.0.0", "feature/x"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	root := t.TempDir()
	want := head(t, src, "refs/heads/v1.0.0")
	co, err := Fetch(context.Background(), root, "p", src, "v1.0.0", "", Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if co.Commit != want {
		t.Errorf("commit = %s, want the branch's %s", co.Commit, want)
	}
	if co.Dir != filepath.Join(root, "p", "v1.0.0") {
		t.Errorf("dir = %s, want the checkout of the name", co.Dir)
	}

	absent := strings.Repeat("0", 40)
	_, err = Fetch(context.Background(), root, "p", src, "v1.0.0", absent, Auth{})
	if err == nil || !strings.Contains(err.Error(), "is at "+want) {
		t.Errorf("error = %v, want it to say the branch is at %s", err, want)
	}
}

// A name that is a full ref already is fetched as it is: the head of a pull request, which is
// no branch of the repository, and HEAD, which a pipeline on a detached checkout sends.
func TestFetchTakesAFullRefAsItIs(t *testing.T) {
	src := origin(t)
	cmd := exec.Command("git", "update-ref", "refs/pull/7/head", "feature/x")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git update-ref: %v: %s", err, out)
	}
	for name, at := range map[string]string{
		"refs/pull/7/head": "feature/x",
		"refs/heads/main":  "main",
		"HEAD":             "main",
	} {
		co, err := Fetch(context.Background(), t.TempDir(), "p", src, name, "", Auth{})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want := head(t, src, at); co.Commit != want {
			t.Errorf("%s: commit = %s, want %s", name, co.Commit, want)
		}
	}
}

// Tags names every tag of a remote once, lightweight or annotated, with no history fetched.
func TestTagsListsTheRemotesTags(t *testing.T) {
	src := origin(t)
	for _, args := range [][]string{{"tag", "v1.0.0"}, {"tag", "-a", "api/v2.0.0", "-m", "two"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	tags, _, err := Tags(context.Background(), src, Auth{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tags, " ") != "api/v2.0.0 v1.0.0" {
		t.Errorf("tags = %v", tags)
	}
	if _, _, err := Tags(context.Background(), filepath.Join(t.TempDir(), "none"), Auth{}); err == nil ||
		!strings.Contains(err.Error(), "reading the tags") {
		t.Errorf("a remote that is not there: %v", err)
	}
	if _, _, err := Tags(context.Background(), "file://"+src, Auth{Restrict: true}); err == nil {
		t.Error("a restricted auth read a local path")
	}
}
