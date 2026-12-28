package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"syscall"
)

// seen is what a stat walk knows about one path.
type seen struct {
	mode               uint32
	size, mtime, ctime int64
	ino                uint64
}

// scanTree is the baseline: stat every path, read no content.
// A directory counts with mode and inode only, because its times move when a
// temporary file comes and goes.
func scanTree(root string) map[string]seen {
	out := map[string]seen{}
	walk(root, func(path string, st *syscall.Stat_t) {
		s := seen{mode: st.Mode, ino: st.Ino}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			s.size, s.mtime, s.ctime = st.Size, st.Mtim.Nano(), st.Ctim.Nano()
		}
		out[path] = s
	})
	return out
}

func sameScan(a, b map[string]seen, ignoreCtime bool) bool {
	return maps.EqualFunc(a, b, func(x, y seen) bool {
		if ignoreCtime {
			x.ctime, y.ctime = 0, 0
		}
		return x == y
	})
}

// hashTree is the truth: content and every piece of metadata that the
// definition in the README names.
func hashTree(root string) map[string]string {
	out := map[string]string{}
	walk(root, func(path string, st *syscall.Stat_t) {
		v := fmt.Sprintf("%o %d:%d", st.Mode, st.Uid, st.Gid)
		kind := st.Mode & syscall.S_IFMT
		if kind != syscall.S_IFDIR {
			v += fmt.Sprintf(" links=%d mtime=%d", st.Nlink, st.Mtim.Nano())
		}
		switch kind {
		case syscall.S_IFREG:
			f, err := os.Open(path)
			check(err)
			h := sha256.New()
			_, err = io.Copy(h, f)
			check(err)
			check(f.Close())
			v += fmt.Sprintf(" sha=%x", h.Sum(nil))
		case syscall.S_IFLNK:
			target, err := os.Readlink(path)
			check(err)
			v += " to=" + target
		}
		if kind != syscall.S_IFLNK {
			v += xattrs(path)
		}
		out[path] = v
	})
	return out
}

func xattrs(path string) (v string) {
	names := make([]byte, 4096)
	n, err := syscall.Listxattr(path, names)
	check(err)
	for start, i := 0, 0; i < n; i++ {
		if names[i] != 0 {
			continue
		}
		name := string(names[start:i])
		start = i + 1
		val := make([]byte, 4096)
		m, err := syscall.Getxattr(path, name, val)
		check(err)
		v += fmt.Sprintf(" %s=%x", name, val[:m])
	}
	return v
}

func walk(root string, visit func(string, *syscall.Stat_t)) {
	check(filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(path, &st); err != nil {
			return err
		}
		visit(path, &st)
		return nil
	}))
}
