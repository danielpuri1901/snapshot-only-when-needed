package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

type command struct{ category, line string }

// readCommands reads "category: shell command" lines.
func readCommands() (out []command) {
	f, err := os.Open("commands.txt")
	check(err)
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if l := lines.Text(); l != "" && !strings.HasPrefix(l, "#") {
			category, line, ok := strings.Cut(l, ": ")
			if !ok {
				check(fmt.Errorf("bad line %q", l))
			}
			out = append(out, command{category, line})
		}
	}
	check(lines.Err())
	return out
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// run goes through the commands once. With alone set it writes alone.tsv, for
// the plain scan. Without it, it writes the results and takes the scan columns
// from alone.tsv.
func run(tree, object, out string, alone bool) {
	check(os.MkdirAll(out, 0o755))
	s := newSandbox(tree)
	defer s.close()
	var t *tracer
	var scanAlone []map[string]change
	decisionsName, detailsName := "/alone.tsv", "/alone-details.tsv"
	if !alone {
		var err error
		t, err = attach(object, tree)
		check(err)
		defer t.close()
		scanAlone = readDecisions(out + "/alone.tsv")
		decisionsName, detailsName = "/decisions.tsv", "/details.tsv"
	}

	decisions, err := os.Create(out + decisionsName)
	check(err)
	details, err := os.Create(out + detailsName)
	check(err)
	fmt.Fprint(decisions, "step\tcategory")
	for _, d := range deciders {
		fmt.Fprintf(decisions, "\t%s files\t%s processes", d, d)
	}
	fmt.Fprintln(decisions)
	fmt.Fprintln(details, "step\thooks\tscan µs\tscan+ µs\tebpf µs\ttruth µs\tcommand")

	var last state
	s.freeze(true)
	decide(s, t, &last, alone)
	s.freeze(false)

	for i, c := range readCommands() {
		if err := s.run(c.line); err != nil {
			check(fmt.Errorf("step %d %q: %w", i+1, c.line, err))
		}
		s.freeze(true)
		r := decide(s, t, &last, alone)
		s.freeze(false)
		if !alone {
			// The truth must be the same in both passes.
			if r.got["truth"] != scanAlone[i]["truth"] {
				check(fmt.Errorf("step %d %q: truth differs between passes: %v and %v", i+1, c.line, scanAlone[i]["truth"], r.got["truth"]))
			}
			r.got["scan"], r.got["scan-without-ctime"] = scanAlone[i]["scan"], scanAlone[i]["scan-without-ctime"]
		}

		fmt.Fprintf(decisions, "%d\t%s", i+1, c.category)
		for _, d := range deciders {
			fmt.Fprintf(decisions, "\t%d\t%d", bit(r.got[d].files), bit(r.got[d].procs))
		}
		fmt.Fprintln(decisions)
		fmt.Fprintf(details, "%d\t%s\t%d\t%d\t%d\t%d\t%s\n", i+1, hookList(r.hooks), r.cost["scan"].Microseconds(),
			r.cost["scan+"].Microseconds(), r.cost["ebpf"].Microseconds(), r.cost["truth"].Microseconds(), c.line)
	}
	check(decisions.Close())
	check(details.Close())

	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	check(err)
	check(os.WriteFile(out+"/environment.txt", fmt.Appendf(nil, "kernel %srunner image %s %s\n",
		release, os.Getenv("ImageOS"), os.Getenv("ImageVersion")), 0o644))
}
