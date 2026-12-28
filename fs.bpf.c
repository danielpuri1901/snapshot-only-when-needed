//go:build ignore

// Counts file changes on one file system, the sandbox's own.
// No headers: only one helper is used, and CO-RE relocates the struct fields.
// The license string must be GPL compatible, or the verifier refuses direct
// reads of kernel structs.
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) __typeof__(val) *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct super_block {
	u32 s_dev;
};
struct inode {
	struct super_block *i_sb;
};
struct dentry {
	struct super_block *d_sb;
};
struct file {
	struct inode *f_inode;
};
struct vm_area_struct {
	unsigned long vm_flags;
	struct file *vm_file;
};
#pragma clang attribute pop

#define MAY_WRITE 2
#define PROT_WRITE 2
#define MAP_SHARED 1
#define VM_SHARED 8

const volatile u32 target_dev;

struct {
	__uint(type, 2); // BPF_MAP_TYPE_ARRAY
	__uint(max_entries, 16);
	__type(key, u32);
	__type(value, u64);
} hits SEC(".maps");

static __attribute__((always_inline)) void hit(struct super_block *sb, u32 hook)
{
	if (sb->s_dev != target_dev)
		return;
	u64 *count = bpf_map_lookup_elem(&hits, &hook);
	if (count)
		__sync_fetch_and_add(count, 1);
}

#define HOOK(fn) SEC("fentry/security_" #fn) int on_##fn(u64 *ctx)
#define DIR_HOOK(fn, arg, id)                              \
	HOOK(fn)                                           \
	{                                                  \
		hit(((struct inode *)ctx[arg])->i_sb, id); \
		return 0;                                  \
	}
#define DENTRY_HOOK(fn, arg, id)                            \
	HOOK(fn)                                            \
	{                                                   \
		hit(((struct dentry *)ctx[arg])->d_sb, id); \
		return 0;                                   \
	}

// write, pwrite, writev, splice, copy_file_range, fallocate, io_uring writes
HOOK(file_permission)
{
	struct file *f = (struct file *)ctx[0];
	if ((int)ctx[1] & MAY_WRITE)
		hit(f->f_inode->i_sb, 0);
	return 0;
}

HOOK(mmap_file)
{
	struct file *f = (struct file *)ctx[0];
	if (f && (ctx[1] & PROT_WRITE) && (ctx[2] & MAP_SHARED))
		hit(f->f_inode->i_sb, 1);
	return 0;
}

HOOK(file_mprotect)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)ctx[0];
	if (!(ctx[2] & PROT_WRITE) || !(vma->vm_flags & VM_SHARED))
		return 0;
	struct file *f = vma->vm_file;
	if (f)
		hit(f->f_inode->i_sb, 2);
	return 0;
}

DIR_HOOK(inode_create, 0, 3)
DIR_HOOK(inode_mkdir, 0, 4)
DIR_HOOK(inode_unlink, 0, 5)
DIR_HOOK(inode_rmdir, 0, 6)
DIR_HOOK(inode_symlink, 0, 7)
DIR_HOOK(inode_link, 1, 8)
DIR_HOOK(inode_rename, 0, 9)
DIR_HOOK(inode_mknod, 0, 10)
DENTRY_HOOK(inode_setattr, 1, 11) // chmod, chown, utime, truncate
DENTRY_HOOK(inode_setxattr, 1, 12)
DENTRY_HOOK(inode_removexattr, 1, 13)

char _license[] SEC("license") = "Dual MIT/GPL";
