package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// A sandbox is one directory tree on its own file system plus one cgroup.
type sandbox struct {
	tree, cgroup string
	cgroupFD     *os.File
}

func newSandbox(tree string) *sandbox {
	s := &sandbox{tree: tree, cgroup: "/sys/fs/cgroup/snapshot-sandbox"}
	check(os.MkdirAll(s.cgroup, 0o755))
	f, err := os.Open(s.cgroup)
	check(err)
	s.cgroupFD = f
	return s
}

// run executes one command and waits for its shell, not for what the shell
// left in the background. All commands share CPU 0, and restartable sequences
// are off, so that the kernel writes nothing into an idle process.
func (s *sandbox) run(command string) error {
	cmd := exec.Command("taskset", "-c", "0", "bash", "-c", command)
	cmd.Dir = s.tree + "/work"
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + s.tree + "/home", "TMPDIR=" + s.tree + "/tmp",
		"LANG=C.UTF-8", "GLIBC_TUNABLES=glibc.pthread.rseq=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(s.cgroupFD.Fd())}
	return cmd.Run()
}

func (s *sandbox) freeze(on bool) {
	v := "0"
	if on {
		v = "1"
	}
	check(os.WriteFile(s.cgroup+"/cgroup.freeze", []byte(v), 0o644))
	for range 5000 {
		data, err := os.ReadFile(s.cgroup + "/cgroup.events")
		check(err)
		if strings.Contains(string(data), "frozen "+v) {
			return
		}
		time.Sleep(200 * time.Microsecond)
	}
	check(fmt.Errorf("cgroup did not reach frozen %s", v))
}

func (s *sandbox) close() {
	check(os.WriteFile(s.cgroup+"/cgroup.kill", []byte("1"), 0o644))
	for range 100 {
		if len(listProcs(s.cgroup)) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.cgroupFD.Close()
	check(os.Remove(s.cgroup))
}
