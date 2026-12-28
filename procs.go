package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
)

// listProcs maps each live PID in the cgroup to its start time.
func listProcs(cgroup string) map[int]string {
	data, err := os.ReadFile(cgroup + "/cgroup.procs")
	check(err)
	out := map[int]string{}
	for _, f := range strings.Fields(string(data)) {
		pid, err := strconv.Atoi(f)
		check(err)
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		check(err)
		// The command name can hold spaces, so count fields after the last ")".
		out[pid] = strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))[19]
	}
	return out
}

type region struct {
	start, end uint64
	perms      string
	path       string
}

func regions(pid int) (out []region) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	check(err)
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		p := strings.Fields(lines.Text())
		lo, hi, _ := strings.Cut(p[0], "-")
		var r region
		r.start, err = strconv.ParseUint(lo, 16, 64)
		check(err)
		r.end, err = strconv.ParseUint(hi, 16, 64)
		check(err)
		r.perms = p[1]
		if len(p) > 5 {
			r.path = strings.Join(p[5:], " ")
		}
		if r.path != "[vvar]" && r.path != "[vsyscall]" && r.path != "[vdso]" && r.path != "[vvar_vclock]" {
			out = append(out, r)
		}
	}
	check(lines.Err())
	return out
}

// softDirty reports whether a surviving process wrote to any page since the
// last clearSoftDirty. Bit 55 of a pagemap entry is the soft-dirty bit.
func softDirty(pid int) bool {
	f, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	check(err)
	defer f.Close()
	page := uint64(os.Getpagesize())
	buf := make([]byte, 8*4096)
	for _, r := range regions(pid) {
		if r.perms[1] != 'w' {
			continue
		}
		for at := r.start / page; at < r.end/page; {
			n := min(r.end/page-at, 4096)
			_, err := f.ReadAt(buf[:8*n], int64(8*at))
			check(err)
			for i := range n {
				if binary.LittleEndian.Uint64(buf[8*i:])&(1<<55) != 0 {
					return true
				}
			}
			at += n
		}
	}
	return false
}

func clearSoftDirty(procs map[int]string) {
	for pid := range procs {
		check(os.WriteFile(fmt.Sprintf("/proc/%d/clear_refs", pid), []byte("4"), 0o200))
	}
}

// memoryChanged is what scan+ and eBPF use: the process list, then the dirty
// bits of the survivors.
func memoryChanged(before, now map[int]string) bool {
	if !maps.Equal(before, now) {
		return true
	}
	for pid := range now {
		if softDirty(pid) {
			return true
		}
	}
	return false
}

// sharedWritable reports a live mapping through which a process can change a
// sandbox file with no system call.
func sharedWritable(procs map[int]string, tree string) bool {
	for pid := range procs {
		for _, r := range regions(pid) {
			if r.perms[1] == 'w' && r.perms[3] == 's' && strings.HasPrefix(r.path, tree+"/") {
				return true
			}
		}
	}
	return false
}

// hashProcs is the truth for processes: memory layout, writable memory, open
// files and working directory of each live process.
func hashProcs(procs map[int]string) map[string]string {
	out := map[string]string{}
	for pid, start := range procs {
		h := sha256.New()
		dir := fmt.Sprintf("/proc/%d", pid)
		cwd, err := os.Readlink(dir + "/cwd")
		check(err)
		fmt.Fprintln(h, cwd)
		fds, err := os.ReadDir(dir + "/fd")
		check(err)
		names := []string{}
		for _, fd := range fds {
			names = append(names, fd.Name())
		}
		slices.Sort(names)
		for _, fd := range names {
			target, err := os.Readlink(dir + "/fd/" + fd)
			check(err)
			info, err := os.ReadFile(dir + "/fdinfo/" + fd)
			check(err)
			pos, flags, _ := strings.Cut(string(info), "\n")
			flags, _, _ = strings.Cut(flags, "\n")
			fmt.Fprintln(h, fd, target, pos, flags)
		}
		mem, err := os.Open(dir + "/mem")
		check(err)
		for _, r := range regions(pid) {
			fmt.Fprintln(h, r.start, r.end, r.perms, r.path)
			if r.perms[1] == 'w' {
				n, err := io.Copy(h, io.NewSectionReader(mem, int64(r.start), int64(r.end-r.start)))
				if err != nil {
					fmt.Fprintln(h, "unreadable after", n)
				}
			}
		}
		check(mem.Close())
		out[fmt.Sprintf("%d@%s", pid, start)] = fmt.Sprintf("%x", h.Sum(nil))
	}
	return out
}
