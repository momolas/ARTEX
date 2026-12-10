//go:build unix

package agent

import (
	"io/fs"
	"os"
	"syscall"
)

// extraHardLinks reports a file that has a name besides the one being opened.
func extraHardLinks(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}

// openReadNoBlock opens rel inside r with O_NONBLOCK so a FIFO swapped in after
// Stat/Lstat never blocks a locked OS thread inside RunAsFileToolIdentity.
func openReadNoBlock(r *os.Root, rel string) (*os.File, error) {
	return r.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
