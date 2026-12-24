// Package cli implements the IC-02 ic02-cli-4 command contract: help, version,
// validate (structural-only, one file or the project), resume check
// (supplied-snapshot-only) and the G1 candidate commands gate check, gate subject,
// gate status, gate event, approval sign and change (IC-02 revision 4 candidate).
package cli

import (
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/barisakdas/aip/internal/g1"
	"github.com/barisakdas/aip/internal/govern"
	"github.com/barisakdas/aip/internal/structural"
)

// deps are the dependencies of one run. Run uses defaultDeps; a test builds its own and changes
// only that value, so no test changes package state.
type deps struct {
	loadCatalog func() (*structural.Catalog, error)        // the embedded Accepted S6 catalog
	wd          func() (string, error)                     // where validate --project discovery starts
	beforeOpen  func(path string)                          // runs just before every open (a test swaps the path in between)
	fileLinks   func(*os.File, fs.FileInfo) (uint64, bool) // the hard-link count of an open file
	limits      walkLimits                                 // the §6 walk bounds
	// The command implementations; tests replace them to inject internal failures.
	validate   func(d *deps, path string) (validateData, error)
	project    func(d *deps) (projectData, error)
	references func(d *deps) (referencesData, error) // validate --project --references (revision 5 candidate)
	resume     func(d *deps, path string) ([]string, int)
	// G1 (revision 4): gfs is the loader's only file access.
	gfs          g1.FS
	gateCheck    func(d *deps, path string) (govern.Result, error)
	gateSubject  func(d *deps, path string) (g1.SubjectReport, error)
	gateStatus   func(d *deps, path string) (g1.StatusReport, error)
	gateEvent    func(d *deps, path string) (*g1.EventDoc, []govern.Finding, error)
	approvalSign func(d *deps, path string) (*g1.Approval, []govern.Finding, error)
	// Change-record authoring (G1 §8.1): wfs is the only write access, clock the default event time.
	wfs   g1.WriteFS
	clock func() time.Time
}

// defaultDeps returns the production dependencies: the real catalog, working directory, opens,
// link counts and the H8 limits.
func defaultDeps() *deps {
	return &deps{
		loadCatalog: structural.LoadCatalog,
		wd:          os.Getwd,
		beforeOpen:  func(string) {},
		fileLinks:   linkCount,
		limits:      projectLimits,
		validate:    (*deps).validateFile,
		project:     (*deps).validateProject,
		references:  (*deps).validateReferences,
		resume:      (*deps).resumeFile,
		gfs:         g1.OSFS{},
		gateCheck:   func(d *deps, p string) (govern.Result, error) { return g1.Check(p, d.gfs) },
		gateSubject: func(d *deps, p string) (g1.SubjectReport, error) { return g1.Subjects(p, d.gfs) },
		gateStatus:  func(d *deps, p string) (g1.StatusReport, error) { return g1.Status(p, d.gfs) },
		gateEvent: func(d *deps, p string) (*g1.EventDoc, []govern.Finding, error) {
			return g1.ProposeEvent(p, d.gfs)
		},
		approvalSign: func(d *deps, p string) (*g1.Approval, []govern.Finding, error) {
			return g1.SignApproval(p, d.gfs)
		},
		wfs:   g1.OSFS{},
		clock: time.Now,
	}
}

// Run never reads stdin, environment, network or subprocesses. Only the change commands write, and
// only beneath <repo>/.ai/changes/<changeId>/ (the change file and approvals/<gate>-<approver>.json, plus the
// lock file .change.lock while they run);
// they alone read the system clock, when --at is absent. Every other command writes no file. It reads the one file named by validate or resume check or, for validate --project,
// the current directory, its ancestors and the project tree. gate check, gate subject and
// gate status read the request file and the files it names; gate event also reads its event request and
// prints the event for a human or agent to append (it writes nothing); approval sign also reads the key file its
// sign request names and never prints key material (IC-02 revision 4). It never echoes a token;
// the only paths it prints are the discovered project root, shadowed roots and portable
// project-relative paths (IC-02 revision 3).
func Run(args []string, stdout, stderr io.Writer) int { return defaultDeps().run(args, stdout, stderr) }

func (d *deps) run(args []string, stdout, stderr io.Writer) int {
	return d.execute(parse(args), stdout, stderr)
}

func write(w io.Writer, b []byte) bool {
	n, err := w.Write(b)
	return err == nil && n == len(b)
}

func (d *deps) execute(in invocation, stdout, stderr io.Writer) int {
	b, exit, err := d.render(in)
	if err != nil {
		write(stderr, renderError(invocation{json: in.json, contract: in.contract}, "internal_error"))
		return 1
	}
	if exit == 2 || exit == 3 {
		if !write(stderr, b) {
			return 1
		}
		return exit
	}
	// Exit 0 (success) and exit 4 (rejection) both report on stdout.
	if !write(stdout, b) {
		write(stderr, renderError(invocation{json: in.json, contract: in.contract}, "output_error"))
		return 1
	}
	return exit
}
