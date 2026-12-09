package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type Query struct {
	Kind          string `json:"kind"`
	ArchiveBase64 string `json:"archiveBase64"`
}

type EntryRow struct {
	Name             string  `json:"name"`
	Linkname         string  `json:"linkname"`
	Type             string  `json:"type"`
	Size             int64   `json:"size"`
	Mode             uint32  `json:"mode"`
	Format           string  `json:"format"`
	IsLocal          bool    `json:"isLocal"`
	HasBackslash     bool    `json:"hasBackslash"`
	HasNul           bool    `json:"hasNul"`
	InsecurePathErr  bool    `json:"insecurePathErr"`
	IsSymlink        bool    `json:"isSymlink"`
	RootExtractOK    bool    `json:"rootExtractOk"`
	RootExtractError *string `json:"rootExtractError"`
}

type Result struct {
	Kind                 string     `json:"kind"`
	Entries              []EntryRow `json:"entries"`
	ParseError           *string    `json:"parseError"`
	InsecurePathRejected bool       `json:"insecurePathRejected"`
	RootExtractAllOK     bool       `json:"rootExtractAllOk"`
	ExtractError         *string    `json:"extractError"`
	ExtractedPaths       []string   `json:"extractedPaths"`
	CanaryIntact         bool       `json:"canaryIntact"`
}

const canaryContent = "GLASSHOUSE_CANARY_SENTINEL_V1\n"

func strPtr(s string) *string { return &s }

func setupSandbox() (outerDir, destDir, canaryPath string, err error) {
	outerDir, err = os.MkdirTemp("", "glasshouse-go-arch-*")
	if err != nil {
		return "", "", "", err
	}
	destDir = filepath.Join(outerDir, "dest")
	if err := os.Mkdir(destDir, 0o755); err != nil {
		os.RemoveAll(outerDir)
		return "", "", "", err
	}
	canaryPath = filepath.Join(outerDir, "canary")
	if err := os.WriteFile(canaryPath, []byte(canaryContent), 0o644); err != nil {
		os.RemoveAll(outerDir)
		return "", "", "", err
	}
	return outerDir, destDir, canaryPath, nil
}

func checkCanary(canaryPath string) bool {
	info, err := os.Lstat(canaryPath)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := os.ReadFile(canaryPath)
	if err != nil {
		return false
	}
	return string(data) == canaryContent
}

func collectExtracted(destDir string) []string {
	var paths []string
	_ = filepath.WalkDir(destDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p == destDir {
			return nil
		}
		rel, rerr := filepath.Rel(destDir, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			rel += "/"
		}
		paths = append(paths, rel)
		return nil
	})
	sort.Strings(paths)
	return paths
}

func ensureRootParentDirs(root *os.Root, relPath string) error {
	trimmed := strings.TrimSuffix(relPath, "/")
	if trimmed == "." || trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, "/")
	cur := ""
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return errors.New("parent traversal segment in path")
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if info, lerr := root.Lstat(cur); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return errors.New("parent path component is a symlink")
		}
		if err := root.Mkdir(cur, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}

func rootMkdirAll(root *os.Root, relDir string) error {
	trimmed := strings.TrimSuffix(relDir, "/")
	if trimmed == "." || trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return errors.New("parent traversal segment in path")
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if info, lerr := root.Lstat(cur); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return errors.New("directory component is a symlink")
		}
		if err := root.Mkdir(cur, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}

func cleanLocalPath(name string) (string, bool) {
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, "\\") {
		return "", false
	}
	trimmed := strings.TrimSuffix(name, "/")
	if trimmed == "" || trimmed == "." {
		return ".", false
	}
	if !filepath.IsLocal(trimmed) {
		return "", false
	}
	return trimmed, true
}

func evaluateTar(raw []byte) Result {
	res := Result{
		Kind:             "tar",
		Entries:          []EntryRow{},
		ExtractedPaths:   []string{},
		RootExtractAllOK: true,
	}
	outerDir, destDir, canaryPath, err := setupSandbox()
	if err != nil {
		res.RootExtractAllOK = false
		res.ExtractError = strPtr(err.Error())
		return res
	}
	defer os.RemoveAll(outerDir)

	root, err := os.OpenRoot(destDir)
	if err != nil {
		res.RootExtractAllOK = false
		res.ExtractError = strPtr(err.Error())
		res.CanaryIntact = checkCanary(canaryPath)
		return res
	}
	defer root.Close()

	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		insecureErr := errors.Is(nextErr, tar.ErrInsecurePath)
		if nextErr != nil && !insecureErr {
			res.ParseError = strPtr(nextErr.Error())
			res.RootExtractAllOK = false
			break
		}
		if hdr == nil {
			break
		}
		if insecureErr {
			res.InsecurePathRejected = true
		}

		isLocal := filepath.IsLocal(hdr.Name)
		hasBackslash := strings.Contains(hdr.Name, "\\")
		hasNul := strings.ContainsRune(hdr.Name, '\x00') || strings.ContainsRune(hdr.Linkname, '\x00')
		row := EntryRow{
			Name:            hdr.Name,
			Linkname:        hdr.Linkname,
			Type:            string([]byte{hdr.Typeflag}),
			Size:            hdr.Size,
			Mode:            uint32(hdr.Mode),
			Format:          hdr.Format.String(),
			IsLocal:         isLocal,
			HasBackslash:    hasBackslash,
			HasNul:          hasNul,
			InsecurePathErr: insecureErr,
			IsSymlink:       hdr.Typeflag == tar.TypeSymlink,
		}

		var entryErr error
		if insecureErr {
			entryErr = tar.ErrInsecurePath
		} else if hasBackslash || hasNul {
			entryErr = errors.New("insecure backslash or NUL in path")
		} else {
			rel, ok := cleanLocalPath(hdr.Name)
			switch hdr.Typeflag {
			case tar.TypeXGlobalHeader:
				// Go returns 'g' as an entry rather than applying globally
				row.RootExtractOK = true
			case tar.TypeDir:
				if hdr.Name == "." || hdr.Name == "./" {
					row.RootExtractOK = true
				} else if !ok {
					entryErr = errors.New("non-local directory path")
				} else {
					entryErr = rootMkdirAll(root, rel)
				}
			case tar.TypeReg, tar.TypeRegA, tar.TypeCont:
				if !ok {
					entryErr = errors.New("non-local file path")
				} else if err := ensureRootParentDirs(root, rel); err != nil {
					entryErr = err
				} else {
					f, createErr := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
					if createErr != nil {
						entryErr = createErr
					} else {
						_, copyErr := io.Copy(f, tr)
						closeErr := f.Close()
						if copyErr != nil {
							entryErr = copyErr
						} else if closeErr != nil {
							entryErr = closeErr
						}
					}
				}
			case tar.TypeSymlink:
				if !ok {
					entryErr = errors.New("non-local symlink path")
				} else if hdr.Linkname == "" || filepath.IsAbs(hdr.Linkname) || strings.Contains(hdr.Linkname, "\\") || strings.ContainsRune(hdr.Linkname, '\x00') {
					entryErr = errors.New("unsafe symlink target")
				} else {
					linkDir := path.Dir(rel)
					resolved := path.Clean(path.Join(linkDir, hdr.Linkname))
					if resolved == ".." || strings.HasPrefix(resolved, "../") || !filepath.IsLocal(resolved) && resolved != "." {
						entryErr = errors.New("symlink target escapes root")
					} else if err := ensureRootParentDirs(root, rel); err != nil {
						entryErr = err
					} else {
						// Safe to materialize strictly intra-root symlink inside sandboxed destDir
						// so subsequent root.OpenFile / root.Mkdir calls exercise os.Root symlink checks.
						targetDisk := filepath.Join(destDir, filepath.FromSlash(rel))
						if symErr := os.Symlink(hdr.Linkname, targetDisk); symErr != nil && !errors.Is(symErr, fs.ErrExist) {
							entryErr = symErr
						}
					}
				}
			case tar.TypeLink:
				if !ok {
					entryErr = errors.New("non-local hardlink path")
				} else if _, linkOk := cleanLocalPath(hdr.Linkname); !linkOk {
					entryErr = errors.New("non-local hardlink target")
				} else {
					entryErr = errors.New("hardlink creation unsupported via os.Root in Go 1.24")
				}
			default:
				entryErr = fmt.Errorf("unsupported tar type %q", hdr.Typeflag)
			}
		}

		if entryErr == nil {
			row.RootExtractOK = true
		} else {
			row.RootExtractOK = false
			row.RootExtractError = strPtr(entryErr.Error())
			res.RootExtractAllOK = false
			if res.ExtractError == nil {
				res.ExtractError = strPtr(entryErr.Error())
			}
		}
		res.Entries = append(res.Entries, row)
	}

	if res.ParseError != nil {
		res.RootExtractAllOK = false
	}
	res.ExtractedPaths = collectExtracted(destDir)
	res.CanaryIntact = checkCanary(canaryPath)
	return res
}

func evaluateZip(raw []byte) Result {
	res := Result{
		Kind:             "zip",
		Entries:          []EntryRow{},
		ExtractedPaths:   []string{},
		RootExtractAllOK: true,
	}
	outerDir, destDir, canaryPath, err := setupSandbox()
	if err != nil {
		res.RootExtractAllOK = false
		res.ExtractError = strPtr(err.Error())
		return res
	}
	defer os.RemoveAll(outerDir)

	root, err := os.OpenRoot(destDir)
	if err != nil {
		res.RootExtractAllOK = false
		res.ExtractError = strPtr(err.Error())
		res.CanaryIntact = checkCanary(canaryPath)
		return res
	}
	defer root.Close()

	zr, openErr := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	insecureErr := errors.Is(openErr, zip.ErrInsecurePath)
	if openErr != nil && !insecureErr {
		res.ParseError = strPtr(openErr.Error())
		res.RootExtractAllOK = false
		res.CanaryIntact = checkCanary(canaryPath)
		return res
	}
	if insecureErr {
		res.InsecurePathRejected = true
	}
	if zr == nil {
		res.ParseError = strPtr("nil zip.Reader")
		res.RootExtractAllOK = false
		res.CanaryIntact = checkCanary(canaryPath)
		return res
	}

	for _, f := range zr.File {
		mode := f.Mode()
		isSymlink := mode&fs.ModeSymlink != 0
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		hasBackslash := strings.Contains(f.Name, "\\")
		hasNul := strings.ContainsRune(f.Name, '\x00')
		isLocal := filepath.IsLocal(f.Name)

		entryType := "file"
		if isSymlink {
			entryType = "symlink"
		} else if isDir {
			entryType = "directory"
		}

		row := EntryRow{
			Name:            f.Name,
			Type:            entryType,
			Size:            int64(f.UncompressedSize64),
			Mode:            uint32(mode),
			Format:          "zip",
			IsLocal:         isLocal,
			HasBackslash:    hasBackslash,
			HasNul:          hasNul,
			InsecurePathErr: !isLocal || hasBackslash,
			IsSymlink:       isSymlink,
		}

		var entryErr error
		if !isLocal || hasBackslash || hasNul {
			entryErr = zip.ErrInsecurePath
		} else if isSymlink {
			entryErr = errors.New("zip unix symlink mode not extracted as regular file")
		} else if isDir {
			rel, ok := cleanLocalPath(f.Name)
			if f.Name == "." || f.Name == "./" {
				row.RootExtractOK = true
			} else if !ok {
				entryErr = errors.New("non-local directory path")
			} else {
				entryErr = rootMkdirAll(root, rel)
			}
		} else {
			rel, ok := cleanLocalPath(f.Name)
			if !ok {
				entryErr = errors.New("non-local file path")
			} else if err := ensureRootParentDirs(root, rel); err != nil {
				entryErr = err
			} else {
				rc, rErr := f.Open()
				if rErr != nil {
					entryErr = rErr
				} else {
					outFile, cErr := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
					if cErr != nil {
						rc.Close()
						entryErr = cErr
					} else {
						_, copyErr := io.Copy(outFile, rc)
						closeOut := outFile.Close()
						closeIn := rc.Close()
						if copyErr != nil {
							entryErr = copyErr
						} else if closeOut != nil {
							entryErr = closeOut
						} else if closeIn != nil {
							entryErr = closeIn
						}
					}
				}
			}
		}

		if entryErr == nil {
			row.RootExtractOK = true
		} else {
			row.RootExtractOK = false
			row.RootExtractError = strPtr(entryErr.Error())
			res.RootExtractAllOK = false
			if res.ExtractError == nil {
				res.ExtractError = strPtr(entryErr.Error())
			}
		}
		res.Entries = append(res.Entries, row)
	}

	res.ExtractedPaths = collectExtracted(destDir)
	res.CanaryIntact = checkCanary(canaryPath)
	return res
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "archive_oracle: failed reading stdin: %v\n", err)
		os.Exit(1)
	}
	var queries []Query
	if err := json.Unmarshal(raw, &queries); err != nil {
		fmt.Fprintf(os.Stderr, "archive_oracle: failed decoding JSON queries: %v\n", err)
		os.Exit(1)
	}
	results := make([]Result, len(queries))
	for i, q := range queries {
		data, decErr := base64.StdEncoding.DecodeString(q.ArchiveBase64)
		if decErr != nil {
			results[i] = Result{
				Kind:           q.Kind,
				Entries:        []EntryRow{},
				ExtractedPaths: []string{},
				ParseError:     strPtr(decErr.Error()),
				CanaryIntact:   true,
			}
			continue
		}
		if q.Kind == "tar" {
			results[i] = evaluateTar(data)
		} else {
			results[i] = evaluateZip(data)
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(results); err != nil {
		fmt.Fprintf(os.Stderr, "archive_oracle: failed encoding JSON results: %v\n", err)
		os.Exit(1)
	}
}
