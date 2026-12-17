package machines

import (
	"bytes"
	_ "embed"
	"strings"
	"text/template"
)

// The script a machine reports with, served with its token and its addresses written in.
//
//go:embed report.sh
var scriptText string

// The reporter the script runs once, or installs for the daily job: the same on every
// machine, since what is the machine's own reaches it on a descriptor.
//
//go:embed reporter.sh
var reporterText string

var script = template.Must(template.New("report.sh").Funcs(template.FuncMap{"quote": Quote}).Parse(scriptText))

// Reporter is what the script of one machine is written with.
type Reporter struct {
	// Machine names it, repository/branch, in what the script says.
	Machine string
	// ReportURL is where the report is sent.
	ReportURL string
	Token     string
	// Page is the machine's page, which the script points to.
	Page string
}

// Script writes the shell script a machine reports with.  Every value is quoted for the
// shell, whatever it holds: the addresses come from the request, whose Host header is the
// caller's to choose.
func Script(r Reporter) string {
	var b bytes.Buffer
	data := struct {
		Reporter
		Job, Config, Code string
	}{r, jobName(r.Machine), Config(r.ReportURL, r.Token), strings.TrimSuffix(reporterText, "\n")}
	if err := script.Execute(&b, data); err != nil {
		// The template is the package's own and its data are strings: it cannot fail.
		panic(err)
	}
	return b.String()
}

// Config is the configuration curl reads to report: the address and the token.
func Config(reportURL, token string) string {
	return "url = " + curlQuote(reportURL) + "\nheader = " + curlQuote("Authorization: Bearer "+token)
}

// Command is the line a machine runs to report: it reads the script with the token, and
// runs it.  The token reaches curl on its standard input, from printf, which is the shell's
// own: no command line holds it, where any user of the machine would read it with ps.  Daily
// runs the script as root, which installs the job that reports every day.
func Command(scriptURL, token string, daily bool) string {
	line := `printf 'header = "Authorization: Bearer %s"\n' ` + Quote(token) + " | curl -fsS -K - " + Quote(scriptURL) + " | "
	if daily {
		return line + "sudo sh -s daily"
	}
	return line + "sh"
}

// Quote quotes a value for the shell: in single quotes, each one inside closed, escaped and
// opened again.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// curlQuote quotes a value of curl's configuration: in double quotes, a backslash escaping
// a quote, a backslash, and a line's end.
func curlQuote(s string) string {
	return `"` + curlEscapes.Replace(s) + `"`
}

var curlEscapes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)

// jobName is the file the daily job is written to.  run-parts, which runs Debian's daily
// jobs, skips a file whose name holds anything but letters, digits, '_' and '-'.
func jobName(machine string) string {
	return "saarbar-" + strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '-'
	}, machine)
}
