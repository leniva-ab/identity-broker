package policy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing/fstest"
	"time"
)

// maxBundleBytes caps the archive and its uncompressed content (SPEC §5.1).
const maxBundleBytes = 10 << 20

// bundleRoots are the only paths of an owner directory that go into an archive.
var bundleRoots = []string{"owner.yaml", "policies", "apps", "tests"}

// BuildArchive validates the owner directory and writes its deterministic bundle: sorted
// regular files, zeroed owner and times, mode 0644, and a generated roles.json. It
// returns the SHA-256 of the archive bytes, the pin the broker checks at startup.
func BuildArchive(dir string, w io.Writer) (string, error) {
	files := map[string][]byte{}
	for _, root := range bundleRoots {
		err := filepath.WalkDir(filepath.Join(dir, root), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) && root != "owner.yaml" {
					return nil
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(dir, p)
			if !d.Type().IsRegular() {
				return fmt.Errorf("%s: only regular files are allowed in a bundle", filepath.ToSlash(rel))
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = data
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	var total int
	mem := fstest.MapFS{}
	for n, d := range files {
		total += len(d)
		mem[n] = &fstest.MapFile{Data: d, Mode: 0o644}
	}
	if total > maxBundleBytes {
		return "", errors.New("bundle content exceeds 10 MiB")
	}
	// Validate the exact bytes that are archived, not a second read of the disk.
	b, err := LoadFS(mem)
	if err != nil {
		return "", err
	}
	if err := failedCases(b); err != nil {
		return "", err
	}
	roles, err := RolesJSON(b)
	if err != nil {
		return "", err
	}
	files["roles.json"] = roles

	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	tw := tar.NewWriter(zw)
	for _, n := range names {
		h := &tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[n])), ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(h); err != nil {
			return "", err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	sum := sha256.Sum256(buf.Bytes())
	if _, err := w.Write(buf.Bytes()); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

func failedCases(b *Bundle) error {
	var bad []string
	for _, r := range b.RunCases(time.Now()) {
		if !r.Pass {
			bad = append(bad, fmt.Sprintf("%s/%s (got %s)", r.Role, r.Name, r.Got))
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("policy case failed: %s", strings.Join(bad, "; "))
	}
	return nil
}

// capReader fails once more than max bytes have been read through it.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return 0, errors.New("bundle exceeds 10 MiB uncompressed")
	}
	return n, err
}

// LoadArchive checks the archive against its pin before parsing anything, then loads and
// validates it, requires its roles.json to match the policy, and runs the bundle's own
// cases. Any failure means the broker must not start (SPEC §5.1).
func LoadArchive(r io.Reader, wantSHA256 string) (*Bundle, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBundleBytes {
		return nil, errors.New("bundle exceeds 10 MiB")
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, wantSHA256) {
		return nil, errors.New("bundle hash mismatch")
	}

	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	tr := tar.NewReader(&capReader{r: zr, left: maxBundleBytes})
	files := fstest.MapFS{}
	left := int64(maxBundleBytes)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("bundle entry %q is not a regular file", h.Name)
		}
		if !fs.ValidPath(h.Name) || strings.Contains(h.Name, `\`) || !bundlePath(h.Name) {
			return nil, fmt.Errorf("bundle entry %q is not allowed", h.Name)
		}
		if _, dup := files[h.Name]; dup {
			return nil, fmt.Errorf("bundle entry %q is duplicated", h.Name)
		}
		for k := range h.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse") {
				return nil, fmt.Errorf("bundle entry %q is sparse", h.Name)
			}
		}
		if h.Size < 0 || h.Size > left {
			return nil, errors.New("bundle exceeds 10 MiB uncompressed")
		}
		left -= h.Size
		data, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		if int64(len(data)) != h.Size {
			return nil, fmt.Errorf("bundle entry %q is truncated", h.Name)
		}
		files[h.Name] = &fstest.MapFile{Data: data, Mode: 0o644}
	}

	b, err := LoadFS(files)
	if err != nil {
		return nil, err
	}
	want, err := RolesJSON(b)
	if err != nil {
		return nil, err
	}
	if f, ok := files["roles.json"]; !ok || !bytes.Equal(f.Data, want) {
		return nil, errors.New("bundle roles.json does not match the policy")
	}
	if err := failedCases(b); err != nil {
		return nil, err
	}
	b.SHA256 = got
	return b, nil
}

func bundlePath(name string) bool {
	if name == "owner.yaml" || name == "roles.json" {
		return true
	}
	root, _, ok := strings.Cut(name, "/")
	return ok && (root == "policies" || root == "apps" || root == "tests")
}
