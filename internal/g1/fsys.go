package g1

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// FS is the only file access of the loader. OSFS is the real implementation; tests use OSFS over a
// temporary directory or wrap it to inject failures.
type FS interface {
	// ReadFile reads one regular file that is not a link or reparse point, at most limit bytes.
	ReadFile(name string, limit int64) ([]byte, error)
	// ReadFileBeneath reads rel, a slash-separated relative path, beneath dir. Every component must
	// be a plain directory or, at the end, a regular file: a link or reparse point anywhere on the
	// way, an empty, "." or ".." segment, a backslash, a colon or an absolute path is refused.
	ReadFileBeneath(dir, rel string, limit int64) ([]byte, error)
	// ReadDir lists a plain directory (not a link), entries sorted by name.
	ReadDir(name string) ([]fs.DirEntry, error)
	// Lstat describes name without following a final link.
	Lstat(name string) (fs.FileInfo, error)
	// RealPath returns the absolute path with every link resolved.
	RealPath(name string) (string, error)
}

// WriteFS is FS plus the minimal write surface of the `aip change` commands (§8.1). Only those commands
// receive one; every other command keeps writing nothing.
type WriteFS interface {
	FS
	// MkdirAllBeneath creates rel and its missing parents beneath dir. Every existing component must be a
	// plain directory: a link or reparse point anywhere on the way is refused (ErrNotRegular).
	MkdirAllBeneath(dir, rel string) error
	// ReplaceBeneath writes data to rel beneath dir atomically: a temporary file in the same directory,
	// fsync, then rename over rel. Just before the rename the current file is read again: when existed is
	// false it must still be absent, otherwise its bytes must equal old, else ErrConcurrent and nothing is
	// replaced. On any failure the temporary file is removed and rel keeps its previous bytes.
	ReplaceBeneath(dir, rel string, old []byte, existed bool, data []byte) error
	// LockBeneath takes a process-held exclusive lock on a stable regular file.
	// The file stays in place; closing the handle releases the lock, including on process exit.
	// Contention is bounded by LockWait and returns ErrLocked.
	LockBeneath(dir, rel string) (unlock func(), err error)
	// RemoveBeneath removes the regular file rel beneath dir, only while its bytes still equal old (else
	// ErrConcurrent). Used by `change convert` for the YAML file it replaced by change.json.
	RemoveBeneath(dir, rel string, old []byte) error
}

// LockFile is the name of the lock file a writing change command holds in the change directory for
// the whole read, plan, compare and rename (§9.1). It is never read or hashed by the gate.
const LockFile = ".change.lock"

// LockWait bounds the time a command waits for another writer.
const LockWait = 2 * time.Second

// Errors returned by FS implementations besides fs.ErrNotExist.
var (
	ErrTooLarge   = errors.New("g1: file exceeds its size limit")
	ErrNotRegular = errors.New("g1: not a regular file or plain directory, or a link")
	ErrBadPath    = errors.New("g1: path is not a confined relative path")
	// ErrConcurrent: the file changed (or appeared) between the read a write was based on and the write.
	ErrConcurrent = errors.New("g1: concurrent modification")
	// ErrLocked: another writer holds the change directory's lock file.
	ErrLocked = errors.New("g1: the change is locked by another writer")
)

// OSFS reads, and for the change commands writes, the real file system. hook, when set (tests only),
// runs at the named steps of ReplaceBeneath ("written": the temporary file is complete and synced;
// "compared": the current file was re-read and matched); a non-nil result aborts the write there.
type OSFS struct {
	hook func(step string) error
}

// isLink is the rule of internal/cli: a symlink, or a Windows junction or other reparse point (which
// Go reports as irregular).
func isLink(m fs.FileMode) bool { return m&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// pinIdentity loads the file identity now; on Windows os.Lstat reads it lazily from the path, so a
// path swapped before the open would otherwise be compared with itself.
func pinIdentity(fi fs.FileInfo) { os.SameFile(fi, fi) }

func readOpen(f *os.File, before fs.FileInfo, limit int64) ([]byte, error) {
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, ErrNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}

// ReadFile implements FS.
func (OSFS) ReadFile(name string, limit int64) ([]byte, error) {
	before, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if isLink(before.Mode()) || !before.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	pinIdentity(before)
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return readOpen(f, before, limit)
}

// confinedRel reports whether rel is a plain relative slash path that cannot leave its directory.
func confinedRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\:\x00") {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		// Windows strips a trailing dot or space from a name, so "design.md." would open design.md and
		// the same documents would pass there and fail elsewhere. Refused (read as absent), as a
		// non-aliasing OS answers for a name a Windows checkout cannot hold.
		if runtime.GOOS == "windows" && (strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ")) {
			return false
		}
	}
	return true
}

// ReadFileBeneath implements FS. Opens go through an os.Root, so even a component swapped for a link
// after its check cannot lead outside dir.
func (OSFS) ReadFileBeneath(dir, rel string, limit int64) ([]byte, error) {
	if !confinedRel(rel) {
		return nil, ErrBadPath
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	segs := strings.Split(rel, "/")
	var before fs.FileInfo
	for i := range segs {
		name := filepath.FromSlash(strings.Join(segs[:i+1], "/"))
		fi, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if isLink(fi.Mode()) {
			return nil, ErrNotRegular
		}
		if i < len(segs)-1 && !fi.IsDir() {
			return nil, fs.ErrNotExist
		}
		before = fi
	}
	if !before.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	pinIdentity(before)
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	return readOpen(f, before, limit)
}

// ReadDir implements FS.
func (OSFS) ReadDir(name string) ([]fs.DirEntry, error) {
	fi, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if isLink(fi.Mode()) || !fi.IsDir() {
		return nil, ErrNotRegular
	}
	return os.ReadDir(name)
}

// Lstat implements FS.
func (OSFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }

// RealPath implements FS.
func (OSFS) RealPath(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// plainDirs checks that every prefix of segs is a plain directory beneath root (not a link or reparse
// point); a missing component is created when create is set, and is an error otherwise.
func plainDirs(root *os.Root, segs []string, create bool) error {
	for i := range segs {
		name := filepath.FromSlash(strings.Join(segs[:i+1], "/"))
		fi, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) && create {
			if err := root.Mkdir(name, 0o755); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if isLink(fi.Mode()) || !fi.IsDir() {
			return ErrNotRegular
		}
	}
	return nil
}

// MkdirAllBeneath implements WriteFS.
func (OSFS) MkdirAllBeneath(dir, rel string) error {
	if !confinedRel(rel) {
		return ErrBadPath
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return plainDirs(root, strings.Split(rel, "/"), true)
}

func (o OSFS) step(name string) error {
	if o.hook == nil {
		return nil
	}
	return o.hook(name)
}

// ReplaceBeneath implements WriteFS. Every operation goes through an os.Root, and every directory on
// the way is checked to be a plain directory, so no link leads the write elsewhere.
func (o OSFS) ReplaceBeneath(dir, rel string, old []byte, existed bool, data []byte) (err error) {
	if !confinedRel(rel) {
		return ErrBadPath
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	segs := strings.Split(rel, "/")
	if err := plainDirs(root, segs[:len(segs)-1], false); err != nil {
		return err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := strings.Join(append(append([]string{}, segs[:len(segs)-1]...), "."+segs[len(segs)-1]+".tmp-"+hex.EncodeToString(nonce[:])), "/")
	f, err := root.OpenFile(filepath.FromSlash(tmp), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			f.Close()
			root.Remove(filepath.FromSlash(tmp))
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := o.step("written"); err != nil {
		return err
	}
	cur, rerr := o.ReadFileBeneath(dir, rel, MaxChange)
	switch {
	case !existed && !errors.Is(rerr, fs.ErrNotExist):
		return ErrConcurrent
	case existed && rerr != nil:
		return ErrConcurrent
	case existed && !bytes.Equal(cur, old):
		return ErrConcurrent
	}
	if err := o.step("compared"); err != nil {
		return err
	}
	// On Windows a rename over a file that another process has open for a moment (a reader such as
	// `change status`, an indexer or a virus scanner) fails with a sharing violation. The caller holds
	// the change lock, so no other writer can interfere: retry briefly before giving up.
	for attempt := 0; ; attempt++ {
		err = root.Rename(filepath.FromSlash(tmp), filepath.FromSlash(rel))
		if err == nil {
			break
		}
		if attempt >= 20 {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
	renamed = true
	// Best effort: make the rename durable where a directory can be synced (not on Windows).
	if d, err := root.Open(filepath.FromSlash(strings.Join(append([]string{"."}, segs[:len(segs)-1]...), "/"))); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// RemoveBeneath implements WriteFS. The file is re-read through the same confined path checks first.
func (o OSFS) RemoveBeneath(dir, rel string, old []byte) error {
	cur, err := o.ReadFileBeneath(dir, rel, MaxChange)
	if err != nil {
		if errors.Is(err, ErrNotRegular) || errors.Is(err, ErrBadPath) {
			return err
		}
		return ErrConcurrent
	}
	if !bytes.Equal(cur, old) {
		return ErrConcurrent
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Remove(filepath.FromSlash(rel))
}

// LockBeneath keeps an open descriptor for the entire write transaction. The
// stable lock file must never be removed or renamed by a cooperating writer.
func (o OSFS) LockBeneath(dir, rel string) (func(), error) {
	if !confinedRel(rel) {
		return nil, ErrBadPath
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	segs := strings.Split(rel, "/")
	if err := plainDirs(root, segs[:len(segs)-1], false); err != nil {
		return nil, err
	}

	name := filepath.FromSlash(rel)
	if before, err := root.Lstat(name); err == nil {
		if isLink(before.Mode()) || !before.Mode().IsRegular() {
			return nil, ErrNotRegular
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	locked := false
	defer func() {
		if !locked {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(LockWait)
	for {
		acquired, err := tryWriterLock(f)
		if err != nil {
			return nil, err
		}
		if acquired {
			break
		}
		if !time.Now().Before(deadline) {
			return nil, ErrLocked
		}
		time.Sleep(15 * time.Millisecond)
	}
	current, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if isLink(current.Mode()) || !current.Mode().IsRegular() || !os.SameFile(current, info) {
		return nil, ErrNotRegular
	}
	if err := o.step("locked"); err != nil {
		return nil, err
	}
	locked = true
	return func() { f.Close() }, nil
}
