package main

import (
	"fmt"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// The order matches the hook ids in fs.bpf.c.
var hookNames = []string{"file_permission", "mmap_file", "file_mprotect", "inode_create", "inode_mkdir", "inode_unlink",
	"inode_rmdir", "inode_symlink", "inode_link", "inode_rename", "inode_mknod", "inode_setattr", "inode_setxattr", "inode_removexattr"}

const (
	bitMmap   = 1<<1 | 1<<2
	bitRename = 1 << 9
)

type tracer struct {
	coll  *ebpf.Collection
	links []link.Link
}

// attach loads the programs and limits them to the file system that holds dir.
func attach(object, dir string) (*tracer, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return nil, err
	}
	major := (st.Dev>>8)&0xfff | (st.Dev>>32)&^uint64(0xfff)
	minor := st.Dev&0xff | (st.Dev>>12)&^uint64(0xff)

	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		return nil, err
	}
	// The kernel keeps a device number as major<<20 | minor.
	if err := spec.Variables["target_dev"].Set(uint32(major<<20 | minor)); err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	t := &tracer{coll: coll}
	for name, prog := range coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			t.close()
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// fired returns one bit for each hook that ran since the last reset.
func (t *tracer) fired() (mask uint32) {
	for i := range hookNames {
		var n uint64
		check(t.coll.Maps["hits"].Lookup(uint32(i), &n))
		if n > 0 {
			mask |= 1 << i
		}
	}
	return mask
}

func (t *tracer) reset() {
	for i := range hookNames {
		check(t.coll.Maps["hits"].Put(uint32(i), uint64(0)))
	}
}

func (t *tracer) close() {
	for _, l := range t.links {
		l.Close()
	}
	t.coll.Close()
}

func hookList(mask uint32) string {
	var names []string
	for i, n := range hookNames {
		if mask&(1<<i) != 0 {
			names = append(names, n)
		}
	}
	return strings.Join(names, ",")
}
