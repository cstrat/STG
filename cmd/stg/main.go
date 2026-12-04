// Command stg is the SASE Traffic Generator.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"stg/internal/app"
	"stg/internal/campaign"
	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/model"
	"stg/internal/report"
	"stg/internal/server"
	"stg/internal/ui"
)

const usage = `STG - SASE Traffic Generator

Usage:
  stg [ui] [--port N] [--no-open]   Start the web UI (default)
  stg run <campaign.yaml> [flags]   Run a campaign headless and write reports
  stg runs                          List stored runs and their numbers
  stg compare <run> <run> [flags]   Show what changed between two runs
                                    (--csv file, --json file)
  stg categories                    Print the active category bundles as YAML
  stg paths                         Show where STG keeps its files
  stg version                       Print the version

Flags for "run":
  --report <file.html>   Write the HTML report
  --theme <clean|retro>  Report theme (default clean)
  --csv <file.csv>       Write one row per request as CSV
  --json <file.json>     Write the full report as JSON
  --config <file>        Config file (default: per-user config.yaml)
  --db <file>            Results database (default: per-user stg.db)
  --quiet                Only print the summary
  --confirm-portscan     Allow the port scan in this campaign, for this run only

Exit status: 0 on success, 1 on error, 2 if any expected verdict failed,
130 if interrupted.
`

func main() {
	os.Exit(realMain(os.Args[1:]))
}

func realMain(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") && args[0] != "-h" && args[0] != "--help" && args[0] != "-v" && args[0] != "--version" {
		return cmdUI(args)
	}
	switch args[0] {
	case "ui":
		return cmdUI(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "runs":
		return cmdRuns(args[1:])
	case "compare":
		return cmdCompare(args[1:])
	case "categories":
		cat, err := catalog.Load(config.CategoriesPath())
		if err != nil {
			return fail(err)
		}
		b, err := cat.Marshal()
		if err != nil {
			return fail(err)
		}
		os.Stdout.Write(b)
		return 0
	case "paths":
		fmt.Printf("config:      %s\ncategories:  %s (optional override)\ndatabase:    %s\nscreenshots: %s\nprofile:     %s\n",
			config.Path(), config.CategoriesPath(), config.DBPath(), config.ScreenshotDir(), config.Default().Browser.UserDataDir)
		return 0
	case "version", "--version", "-v":
		fmt.Println("stg", app.Version)
		return 0
	case "help", "--help", "-h":
		fmt.Print(usage)
		return 0
	}
	fmt.Fprintf(os.Stderr, "stg: unknown command %q\n\n%s", args[0], usage)
	return 1
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "stg:", err)
	return 1
}

// parseMixed lets flags appear before or after positional arguments.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func cmdUI(args []string) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", -1, "")
	noOpen := fs.Bool("no-open", false, "")
	cfgPath := fs.String("config", "", "")
	dbPath := fs.String("db", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return fail(errors.New("usage: stg [ui] [--port N] [--no-open] [--config file] [--db file]"))
	}
	a, err := app.Load(*cfgPath, *dbPath)
	if err != nil {
		return fail(err)
	}
	defer a.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // a second signal kills
	}()

	srv := server.New(ctx, a)
	ln, err := srv.Listen(*port)
	if err != nil {
		return fail(err)
	}
	fmt.Printf("STG %s - SASE Traffic Generator\nUI: %s\n    (or %s)\n", app.Version, srv.URL(), srv.FallbackURL())
	if srv.PortNote != "" {
		fmt.Println(srv.PortNote)
	}
	if a.BrowserPath != "" {
		fmt.Println("Browser:", a.BrowserPath)
	} else {
		fmt.Println("Browser: none found, so only hit mode is available.", a.BrowserErr)
	}
	fmt.Println("Press Ctrl+C to stop.")
	if a.Config.UI.OpenBrowser && !*noOpen {
		if err := openBrowser(srv.URL()); err != nil {
			fmt.Println("Could not open a browser; open the URL above yourself.")
		}
	}
	if err := srv.Serve(ln); err != nil {
		return fail(err)
	}
	fmt.Println("\nstopped")
	return 0
}

// openBrowser opens url in the user's default browser.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	htmlOut := fs.String("report", "", "")
	theme := fs.String("theme", "clean", "")
	csvOut := fs.String("csv", "", "")
	jsonOut := fs.String("json", "", "")
	cfgPath := fs.String("config", "", "")
	dbPath := fs.String("db", "", "")
	quiet := fs.Bool("quiet", false, "")
	confirmScan := fs.Bool("confirm-portscan", false, "")
	pos, err := parseMixed(fs, args)
	if err != nil {
		return fail(err)
	}
	if len(pos) != 1 {
		return fail(errors.New("usage: stg run <campaign.yaml> [--report out.html]"))
	}
	if *theme != "clean" && *theme != "retro" {
		return fail(errors.New("--theme must be clean or retro"))
	}

	a, err := app.Load(*cfgPath, *dbPath)
	if err != nil {
		return fail(err)
	}
	defer a.Close()
	camp, err := campaign.LoadFile(pos[0], a.Catalog)
	if err != nil {
		return fail(err)
	}

	// The first SIGINT/SIGTERM stops the campaign cleanly; after that the
	// default handler is restored, so a second one kills the process.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()

	runner := a.Runner(nil)
	runner.ConfirmPortScan = *confirmScan
	runner.Emit = func(e campaign.Event) {
		switch e.Type {
		case "run_start":
			ip := e.Run.EgressIP
			if ip == "" {
				ip = "unknown"
			}
			fmt.Printf("STG run #%d: %s (%d requests, egress IP %s)\n", e.Run.ID, e.Run.Name, e.Total, ip)
			if e.Run.Tunnel != "" {
				fmt.Println("SASE tunnel:", strings.TrimSpace(e.Run.Tunnel+" "+e.Run.TunnelPoP))
			}
		case "result":
			if !*quiet {
				printResult(e)
			}
		case "lap":
			fmt.Printf("-- pass %d --\n", e.Lap)
		case "log":
			fmt.Println(e.Message)
		}
	}
	run, err := runner.Run(ctx, camp)
	if err != nil {
		return fail(err)
	}

	results, err := a.Store.Results(run.ID)
	if err != nil {
		return fail(err)
	}
	rep := report.Build(run, results, a.Catalog)
	t := rep.Totals
	fmt.Printf("\n%s: %d requests | allowed %d | blocked %d | warned %d | failed %d | by web filter %d, dns filter %d, other %d\n",
		run.Status, t.Total, t.Allowed, t.Blocked, t.Warned, t.Failed, t.WebFilter, t.DNSFilter, t.OtherMeth)
	if rep.Pass+rep.Fail > 0 {
		fmt.Printf("expected verdicts: %d passed, %d failed\n", rep.Pass, rep.Fail)
	}

	write := func(path string, fn func(io.Writer) error) error {
		if path == "" {
			return nil
		}
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		if err := fn(f); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Println("wrote", path)
		return nil
	}
	if err := errors.Join(
		write(*htmlOut, func(w io.Writer) error {
			return report.WriteHTML(w, rep, report.HTMLOptions{Theme: *theme, ScreenshotDir: config.ScreenshotDir(), FontCSS: ui.FontFaceCSS(*theme)})
		}),
		write(*csvOut, func(w io.Writer) error { return report.WriteCSV(w, rep) }),
		write(*jsonOut, func(w io.Writer) error { return report.WriteJSON(w, rep) }),
	); err != nil {
		return fail(err)
	}

	switch {
	case run.Status == "stopped" && ctx.Err() != nil:
		return 130
	case rep.Fail > 0:
		return 2
	}
	return 0
}

// cmdRuns lists stored runs, newest first.
func cmdRuns(args []string) int {
	fs := flag.NewFlagSet("runs", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "")
	dbPath := fs.String("db", "", "")
	if _, err := parseMixed(fs, args); err != nil {
		return fail(err)
	}
	a, err := app.Load(*cfgPath, *dbPath)
	if err != nil {
		return fail(err)
	}
	defer a.Close()
	runs, err := a.Store.Runs()
	if err != nil {
		return fail(err)
	}
	tallies, err := a.Store.Tallies()
	if err != nil {
		return fail(err)
	}
	fmt.Printf("%5s  %-16s  %-9s  %-7s  %7s %7s %7s %7s  %s\n", "RUN", "STARTED", "STATUS", "TUNNEL", "ALLOWED", "BLOCKED", "WARNED", "FAILED", "CAMPAIGN")
	for _, r := range runs {
		t := tallies[r.ID]
		tun := r.Tunnel
		if tun == "" {
			tun = "-"
		}
		fmt.Printf("%5d  %-16s  %-9s  %-7s  %7d %7d %7d %7d  %s\n", r.ID, r.Started.Local().Format("2006-01-02 15:04"), r.Status, tun,
			t[model.Allowed], t[model.Blocked], t[model.Warned], t[model.Failed], r.Name)
	}
	return 0
}

// cmdCompare prints what changed between two stored runs.
func cmdCompare(args []string) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	csvOut := fs.String("csv", "", "")
	jsonOut := fs.String("json", "", "")
	cfgPath := fs.String("config", "", "")
	dbPath := fs.String("db", "", "")
	pos, err := parseMixed(fs, args)
	if err != nil {
		return fail(err)
	}
	if len(pos) != 2 {
		return fail(errors.New("usage: stg compare <baseline run> <other run> [--csv out.csv] [--json out.json]"))
	}
	a, err := app.Load(*cfgPath, *dbPath)
	if err != nil {
		return fail(err)
	}
	defer a.Close()
	load := func(arg string) (*report.Report, error) {
		id, err := strconv.ParseInt(strings.TrimPrefix(arg, "#"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not a run number (see: stg runs)", arg)
		}
		run, err := a.Store.Run(id)
		if err != nil {
			return nil, fmt.Errorf("no run #%d (see: stg runs)", id)
		}
		results, err := a.Store.Results(id)
		if err != nil {
			return nil, err
		}
		return report.Build(run, results, a.Catalog), nil
	}
	ra, err := load(pos[0])
	if err != nil {
		return fail(err)
	}
	rb, err := load(pos[1])
	if err != nil {
		return fail(err)
	}
	c := report.Compare(ra, rb)
	line := func(r *model.Run, t report.Tally) {
		tun := r.Tunnel
		if tun == "" {
			tun = "not checked"
		}
		fmt.Printf("  #%-4d %-28.28s tunnel %-11s allowed %-4d blocked %-4d warned %-4d failed %d\n", r.ID, r.Name, tun, t.Allowed, t.Blocked, t.Warned, t.Failed)
	}
	fmt.Println("Baseline and other run:")
	line(c.A, c.TotalsA)
	line(c.B, c.TotalsB)
	fmt.Printf("\n%d sites tested in both: %d same verdict, %d changed. Only in #%d: %d. Only in #%d: %d.\n",
		c.Both, c.Same, len(c.Changes), c.A.ID, len(c.OnlyA), c.B.ID, len(c.OnlyB))
	for _, x := range c.Changes {
		fmt.Printf("  %-8s -> %-8s %s  [%s]\n", x.Before, x.After, x.URL, x.CategoryName)
	}
	write := func(path string, fn func(io.Writer) error) error {
		if path == "" {
			return nil
		}
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		if err := fn(f); err != nil {
			f.Close()
			return err
		}
		fmt.Println("wrote", path)
		return f.Close()
	}
	if err := errors.Join(
		write(*csvOut, func(w io.Writer) error { return report.WriteCompareCSV(w, c) }),
		write(*jsonOut, func(w io.Writer) error { return report.WriteCompareJSON(w, c) }),
	); err != nil {
		return fail(err)
	}
	return 0
}

func printResult(e campaign.Event) {
	r := e.Result
	how := r.BlockMethod
	if r.Verdict == model.Failed {
		how = r.FailReason
	}
	if r.Probed {
		how += ", probe"
	}
	if how != "" {
		how = " (" + how + ")"
	}
	extra := ""
	if r.VendorCategory != "" {
		extra = " [" + r.VendorCategory + "]"
	}
	if r.Pass != nil && !*r.Pass {
		extra += " EXPECTED " + strings.ToUpper(r.Expected)
	}
	fmt.Printf("[%3d/%d] %-8s%-20s %3d %7.0fms  %s%s\n", e.Done, e.Total, r.Verdict, how, r.Status, r.Timing.Total, r.URL, extra)
}
