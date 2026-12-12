package policy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type tarEntry struct {
	name string
	typ  byte
	data []byte
}

func buildValid(t *testing.T) (dir string, data []byte, sha string) {
	t.Helper()
	dir = copyDir(t, validDir)
	var buf bytes.Buffer
	sha, err := BuildArchive(dir, &buf)
	if err != nil {
		t.Fatal(err)
	}
	return dir, buf.Bytes(), sha
}

func readEntries(t *testing.T, data []byte) []tarEntry {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var out []tarEntry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out = append(out, tarEntry{h.Name, h.Typeflag, b})
	}
}

func pack(t *testing.T, entries []tarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644, Size: int64(len(e.data))}
		if e.typ == tar.TypeSymlink {
			h.Linkname, h.Size = "x", 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestBuildDeterministic(t *testing.T) {
	dir, a, shaA := buildValid(t)
	if err := os.WriteFile(filepath.Join(dir, "owner.yaml"), mustRead(t, filepath.Join(dir, "owner.yaml")), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "owner.yaml"), future, future); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	shaB, err := BuildArchive(dir, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, buf.Bytes()) || shaA != shaB {
		t.Fatal("archives differ")
	}
	sum := sha256.Sum256(a)
	if shaA != hex.EncodeToString(sum[:]) {
		t.Fatal("returned sha is not the archive hash")
	}
	zr, _ := gzip.NewReader(bytes.NewReader(a))
	if zr.Name != "" || !zr.ModTime.IsZero() {
		t.Fatalf("gzip header not empty: %q %v", zr.Name, zr.ModTime)
	}
	tr := tar.NewReader(zr)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || h.Mode != 0o644 || !h.ModTime.Equal(time.Unix(0, 0)) || h.Typeflag != tar.TypeReg {
			t.Fatalf("%s: header not normalised: %+v", h.Name, h)
		}
		names = append(names, h.Name)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("not sorted: %v", names)
		}
	}
	if !slices.Contains(names, "roles.json") || !slices.Contains(names, "owner.yaml") {
		t.Fatalf("missing entries: %v", names)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBuildIgnoresOtherFiles(t *testing.T) {
	dir := copyDir(t, validDir)
	write(t, dir, "README.md", "x")
	write(t, dir, ".github/workflows/ci.yml", "x")
	var buf bytes.Buffer
	if _, err := BuildArchive(dir, &buf); err != nil {
		t.Fatal(err)
	}
	for _, e := range readEntries(t, buf.Bytes()) {
		if strings.HasPrefix(e.name, ".github") || e.name == "README.md" {
			t.Fatalf("unexpected entry %s", e.name)
		}
	}
}

func TestBuildRejectsSymlink(t *testing.T) {
	dir := copyDir(t, validDir)
	if err := os.Symlink("owner.yaml", filepath.Join(dir, "policies", "link.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildArchive(dir, io.Discard); err == nil {
		t.Fatal("expected error for symlink")
	}
}

func TestLoadArchiveRoundTrip(t *testing.T) {
	dir, data, sha := buildValid(t)
	b, err := LoadArchive(bytes.NewReader(data), sha)
	if err != nil {
		t.Fatal(err)
	}
	if b.SHA256 != sha {
		t.Fatalf("SHA256 = %s, want pin %s", b.SHA256, sha)
	}
	want, _ := LoadDir(dir)
	if len(b.Policies) != len(want.Policies) || b.Owner.Login != want.Owner.Login {
		t.Fatal("bundle differs from directory load")
	}
}

func TestLoadArchivePinMismatch(t *testing.T) {
	_, data, sha := buildValid(t)
	bad := strings.Repeat("0", len(sha))
	_, err := LoadArchive(bytes.NewReader(data), bad)
	if err == nil || err.Error() != "bundle hash mismatch" {
		t.Fatalf("err = %v", err)
	}
	_, err = LoadArchive(bytes.NewReader([]byte("not a gzip")), bad)
	if err == nil || err.Error() != "bundle hash mismatch" {
		t.Fatalf("garbage must fail on hash first, err = %v", err)
	}
}

func TestLoadArchiveTraversal(t *testing.T) {
	_, data, _ := buildValid(t)
	for _, name := range []string{"../evil.yaml", "/abs.yaml", "policies/../../x", "a/./b"} {
		es := append(readEntries(t, data), tarEntry{name, tar.TypeReg, []byte("x")})
		b, sha := pack(t, es)
		if _, err := LoadArchive(bytes.NewReader(b), sha); err == nil {
			t.Fatalf("%q: expected error", name)
		}
	}
}

func TestLoadArchiveRejectsStructure(t *testing.T) {
	_, data, _ := buildValid(t)
	base := readEntries(t, data)
	cases := map[string][]tarEntry{
		"symlink":   append(append([]tarEntry{}, base...), tarEntry{"policies/l.yaml", tar.TypeSymlink, nil}),
		"directory": append(append([]tarEntry{}, base...), tarEntry{"policies/", tar.TypeDir, nil}),
		"duplicate": append(append([]tarEntry{}, base...), base[0]),
	}
	for name, es := range cases {
		b, sha := pack(t, es)
		if _, err := LoadArchive(bytes.NewReader(b), sha); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}

func TestLoadArchiveSizeCap(t *testing.T) {
	_, data, _ := buildValid(t)
	es := append(readEntries(t, data), tarEntry{"tests/big.bin", tar.TypeReg, make([]byte, 11<<20)})
	b, sha := pack(t, es)
	_, err := LoadArchive(bytes.NewReader(b), sha)
	if err == nil || !strings.Contains(err.Error(), "10 MiB") {
		t.Fatalf("err = %v", err)
	}
}

func replaceEntry(es []tarEntry, name, old, repl string) []tarEntry {
	out := append([]tarEntry{}, es...)
	for i := range out {
		if out[i].name == name {
			out[i].data = []byte(strings.Replace(string(out[i].data), old, repl, 1))
		}
	}
	return out
}

func TestLoadArchiveRuleExceedsManifest(t *testing.T) {
	_, data, _ := buildValid(t)
	es := replaceEntry(readEntries(t, data), "policies/release.yaml",
		"permissions: { contents: write }", "permissions: { contents: write, administration: write }")
	b, sha := pack(t, es)
	_, err := LoadArchive(bytes.NewReader(b), sha)
	if err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadArchiveRolesJSONMismatch(t *testing.T) {
	_, data, _ := buildValid(t)
	es := replaceEntry(readEntries(t, data), "roles.json", `"release"`, `"relea5e"`)
	b, sha := pack(t, es)
	if _, err := LoadArchive(bytes.NewReader(b), sha); err == nil || !strings.Contains(err.Error(), "roles.json") {
		t.Fatalf("err = %v", err)
	}
	var without []tarEntry
	for _, e := range readEntries(t, data) {
		if e.name != "roles.json" {
			without = append(without, e)
		}
	}
	b, sha = pack(t, without)
	if _, err := LoadArchive(bytes.NewReader(b), sha); err == nil {
		t.Fatal("missing roles.json must fail")
	}
}

func TestLoadArchiveFailingCase(t *testing.T) {
	_, data, _ := buildValid(t)
	es := replaceEntry(readEntries(t, data), "tests/reader/cases.yaml", "matcher: runner_environment", "matcher: ref")
	b, sha := pack(t, es)
	_, err := LoadArchive(bytes.NewReader(b), sha)
	if err == nil || !strings.Contains(err.Error(), "case") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadArchiveHugeDeclaredSize(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "tests/huge.yaml", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	_, err := LoadArchive(bytes.NewReader(buf.Bytes()), hex.EncodeToString(sum[:]))
	if err == nil || !strings.Contains(err.Error(), "10 MiB") {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildValidatesWalkedBytes(t *testing.T) {
	dir := copyDir(t, validDir)
	write(t, dir, "tests/big.yaml", strings.Repeat("#", 11<<20))
	if _, err := BuildArchive(dir, io.Discard); err == nil || !strings.Contains(err.Error(), "10 MiB") {
		t.Fatalf("err = %v", err)
	}
}
