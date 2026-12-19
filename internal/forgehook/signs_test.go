package forgehook

import "testing"

// GitLab alone sends its secret rather than sign what it delivers.
func TestWhichForgesSign(t *testing.T) {
	for forge, want := range map[string]bool{GitHub: true, Gitea: true, GitLab: false, "bitbucket": false} {
		if Signs(forge) != want {
			t.Errorf("Signs(%s) = %v", forge, !want)
		}
	}
}
