package main

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"time"
)

func median(d []time.Duration) time.Duration {
	slices.Sort(d)
	return d[len(d)/2]
}

// bench measures the cost of one decision on trees of three sizes, and the
// cost the hooks add to commands that only read or only write.
func bench(tree, object, out string) {
	check(os.MkdirAll(out, 0o755))
	f, err := os.Create(out + "/tree-size.tsv")
	check(err)
	fmt.Fprintln(f, "files\tscan µs\tebpf flag µs\tfull hash µs")
	t, err := attach(object, tree)
	check(err)
	dir := tree + "/bench"
	check(os.MkdirAll(dir, 0o755))
	made := 0
	for _, size := range []int{1000, 10000, 100000} {
		for ; made < size; made++ {
			sub := fmt.Sprintf("%s/%04d", dir, made/100)
			if made%100 == 0 {
				check(os.Mkdir(sub, 0o755))
			}
			check(os.WriteFile(fmt.Sprintf("%s/%02d", sub, made%100), make([]byte, 1024), 0o644))
		}
		check(exec.Command("sync").Run())
		var scan, flag, hash []time.Duration
		for range 7 {
			scan = append(scan, timed(func() { scanTree(dir) }))
			flag = append(flag, timed(func() { t.fired(); t.reset() }))
			hash = append(hash, timed(func() { hashTree(dir) }))
		}
		fmt.Fprintf(f, "%d\t%d\t%d\t%d\n", size, median(scan).Microseconds(), median(flag).Microseconds(), median(hash).Microseconds())
	}
	check(f.Close())
	t.close()

	// The hooks sit on every read and write of the machine, not only on the
	// sandbox's, so measure them with one-byte reads and writes.
	g, err := os.Create(out + "/hook-overhead.tsv")
	check(err)
	fmt.Fprintln(g, "command\thooks off ms\thooks on ms")
	for _, c := range []struct{ name, line string }{
		{"200000 one-byte writes", "dd if=/dev/zero of=" + dir + "/w bs=1 count=200000 status=none"},
		{"200000 one-byte reads", "dd if=/dev/zero of=/dev/null bs=1 count=200000 status=none"},
	} {
		var off, on []time.Duration
		one := func() time.Duration {
			return timed(func() { check(exec.Command("sh", "-c", c.line).Run()) })
		}
		for range 9 {
			off = append(off, one())
			t, err := attach(object, tree)
			check(err)
			on = append(on, one())
			t.close()
		}
		fmt.Fprintf(g, "%s\t%d\t%d\n", c.name, median(off).Milliseconds(), median(on).Milliseconds())
	}
	check(g.Close())
	check(os.RemoveAll(dir))
}
