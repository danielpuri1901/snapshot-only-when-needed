package main

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

func readTSV(path string) (rows [][]string) {
	f, err := os.Open(path)
	check(err)
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		rows = append(rows, strings.Split(lines.Text(), "\t"))
	}
	check(lines.Err())
	return rows
}

func number(s string) int {
	n, err := strconv.Atoi(s)
	check(err)
	return n
}

type score struct {
	nothing, files, both       int
	fileMisses, procMisses     int
	fileAlarms, procAlarms     int
	missed                     []int
}

func count(rows []map[string]change, name string) (s score) {
	for i, r := range rows {
		got, truth := r[name], r["truth"]
		switch {
		case got.procs:
			s.both++
		case got.files:
			s.files++
		default:
			s.nothing++
		}
		if truth.files && !got.files {
			s.fileMisses++
		}
		if truth.procs && !got.procs {
			s.procMisses++
		}
		if truth.files && !got.files || truth.procs && !got.procs {
			s.missed = append(s.missed, i)
		}
		s.fileAlarms += bit(got.files && !truth.files)
		s.procAlarms += bit(got.procs && !truth.procs)
	}
	return s
}

func readDecisions(path string) (rows []map[string]change) {
	for _, f := range readTSV(path)[1:] {
		r := map[string]change{}
		for i, d := range deciders {
			r[d] = change{f[2+2*i] == "1", f[3+2*i] == "1"}
		}
		// Not one of the fixed deciders: ask eBPF first, and scan only if it
		// saw a file change.
		r[gated] = change{r["ebpf"].files && r["scan+"].files, r["scan+"].procs}
		rows = append(rows, r)
	}
	return rows
}

const gated = "ebpf, then scan+ to confirm"

func spread(d []time.Duration) string {
	slices.Sort(d)
	ms := func(x time.Duration) float64 { return float64(x.Microseconds()) / 1000 }
	return fmt.Sprintf("%.2f / %.2f", ms(d[len(d)/2]), ms(d[len(d)*95/100]))
}

// report rewrites the results part of README.md from the files in dir.
func report(dir string) {
	rows := readDecisions(dir + "/decisions.tsv")
	details := readTSV(dir + "/details.tsv")[1:]
	total := len(rows)
	share := func(n int) string { return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(total)) }
	us := func(s string) time.Duration { return time.Duration(number(s)) * time.Microsecond }

	cost := map[string][]time.Duration{}
	for i, f := range details {
		for j, d := range []string{"scan", "scan+", "ebpf", "truth"} {
			cost[d] = append(cost[d], us(f[2+j]))
		}
		c := us(f[4])
		if rows[i]["ebpf"].files {
			c += us(f[3])
		}
		cost[gated] = append(cost[gated], c)
	}

	var b strings.Builder
	best := count(rows, "truth")
	verdict := func(name string) string {
		s := count(rows, name)
		if len(s.missed) > 0 {
			return fmt.Sprintf("does not count (%d steps missed)", len(s.missed))
		}
		return share(s.nothing)
	}
	fmt.Fprintf(&b, "Over %d commands, the best possible share of skipped steps is **%s**.\n", total, share(best.nothing))
	fmt.Fprintf(&b, "The scan baseline: **%s**.\n", verdict("scan"))
	fmt.Fprintf(&b, "scan+: **%s**.\n", verdict("scan+"))
	fmt.Fprintf(&b, "eBPF: **%s**.\n", verdict("ebpf"))

	b.WriteString("\n| decider | nothing | files only | files and processes | file misses | process misses | false alarms (files / processes) | ms per command (median / p95) |\n|---|---|---|---|---|---|---|---|\n")
	for _, d := range []string{"truth", "scan", "scan+", "ebpf", gated} {
		s := count(rows, d)
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %d | %d / %d | %s |\n", d, share(s.nothing), share(s.files), share(s.both),
			s.fileMisses, s.procMisses, s.fileAlarms, s.procAlarms, spread(cost[d]))
	}
	fmt.Fprintf(&b, "\nThe last row is not one of the fixed deciders. It is computed from the eBPF and scan+ rows.\n")

	b.WriteString("\n### Planted bugs\n\n| planted bug | steps missed | first missed command |\n|---|---|---|\n")
	for _, d := range deciders[4:] {
		s := count(rows, d)
		base := count(rows, "scan")
		if strings.HasPrefix(d, "ebpf") {
			base = count(rows, "ebpf")
		}
		first := "none"
		for _, i := range s.missed {
			if !slices.Contains(base.missed, i) {
				first = code(details[i][6])
				break
			}
		}
		fmt.Fprintf(&b, "| %s | %d | %s |\n", d, len(s.missed), first)
	}

	for _, d := range []string{"scan", "scan+", "ebpf"} {
		s := count(rows, d)
		if len(s.missed) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n### Steps that %s missed\n\n| step | command |\n|---|---|\n", d)
		for _, i := range s.missed {
			fmt.Fprintf(&b, "| %d | %s |\n", i+1, code(details[i][6]))
		}
	}

	b.WriteString("\n### Cost of one decision by tree size (median, ms)\n\n| files of 1 KB | scan walk | eBPF flag | full hash |\n|---|---|---|---|\n")
	for _, f := range readTSV(dir + "/tree-size.tsv")[1:] {
		fmt.Fprintf(&b, "| %s | %.3f | %.3f | %.3f |\n", f[0], float64(number(f[1]))/1000, float64(number(f[2]))/1000, float64(number(f[3]))/1000)
	}
	b.WriteString("\n### Cost of the hooks on the commands (median, ms)\n\n| command | hooks off | hooks on |\n|---|---|---|\n")
	for _, f := range readTSV(dir + "/hook-overhead.tsv")[1:] {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", f[0], f[1], f[2])
	}
	env, err := os.ReadFile(dir + "/environment.txt")
	check(err)
	fmt.Fprintf(&b, "\nMeasured on %s. Source files: [results/](results/).\n", strings.Join(strings.Split(strings.TrimSpace(string(env)), "\n"), ", "))

	readme, err := os.ReadFile("README.md")
	check(err)
	head, rest, ok1 := strings.Cut(string(readme), "<!-- results:start -->\n")
	_, tail, ok2 := strings.Cut(rest, "<!-- results:end -->")
	if !ok1 || !ok2 {
		check(fmt.Errorf("README.md has no result markers"))
	}
	check(os.WriteFile("README.md", []byte(head+"<!-- results:start -->\n"+b.String()+"<!-- results:end -->"+tail), 0o644))
}

func code(s string) string { return "`" + strings.ReplaceAll(s, "|", `\|`) + "`" }
