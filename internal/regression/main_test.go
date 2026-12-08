package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNormalizeImportsUsesWorkspaceModule(t *testing.T) {
	const modulePath = "github.com/tragicpixel/yubihsm-go"
	const source = `package example
// github.com/indoff/yubihsm-go/commands is historical documentation.
import (
	old "github.com/certusone/yubihsm-go"
	"github.com/certusone/yubihsm-go/commands"
	_ "github.com/indoff/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/securechannel"
	"github.com/indoff/yubihsm-go-extra/commands"
	"github.com/certusone/yubihsm-go-other/commands"
	"github.com/enceve/crypto/cmac"
)
const original = "github.com/certusone/yubihsm-go/commands"
`
	actual, err := normalizeImports([]byte(source), modulePath)
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "normalized.go", actual, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		modulePath,
		modulePath + "/commands",
		modulePath + "/connector",
		modulePath + "/securechannel",
		"github.com/indoff/yubihsm-go-extra/commands",
		"github.com/certusone/yubihsm-go-other/commands",
		"github.com/enceve/crypto/cmac",
	}
	for i, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path != want[i] {
			t.Fatalf("import %d = %q (%v), want %q", i, path, err, want[i])
		}
	}
	if file.Imports[0].Name.Name != "old" || file.Imports[2].Name.Name != "_" {
		t.Fatal("import aliases changed")
	}
	for _, preserved := range []string{
		"// github.com/indoff/yubihsm-go/commands is historical documentation.",
		`const original = "github.com/certusone/yubihsm-go/commands"`,
	} {
		if !bytes.Contains(actual, []byte(preserved)) {
			t.Fatalf("non-import source was rewritten: %q", preserved)
		}
	}
	again, err := normalizeImports(actual, modulePath)
	if err != nil || !bytes.Equal(actual, again) {
		t.Fatalf("normalization is not idempotent: %v", err)
	}
}

func TestReadModulePathFromGoMod(t *testing.T) {
	for _, directive := range []string{
		"module github.com/tragicpixel/yubihsm-go",
		"module \"github.com/another-owner/local-fork\" // fork name",
	} {
		t.Run(directive, func(t *testing.T) {
			dir := t.TempDir()
			original := []byte(directive + "\n\ngo 1.19\n")
			path := filepath.Join(dir, "go.mod")
			if err := os.WriteFile(path, original, 0644); err != nil {
				t.Fatal(err)
			}
			modulePath, err := readModulePath(dir)
			if err != nil {
				t.Fatal(err)
			}
			want := "github.com/tragicpixel/yubihsm-go"
			if strings.Contains(directive, "another-owner") {
				want = "github.com/another-owner/local-fork"
			}
			if modulePath != want {
				t.Fatalf("module path = %q, want %q", modulePath, want)
			}
			actual, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(actual, original) {
				t.Fatalf("reading module path changed go.mod: %v", err)
			}
		})
	}
	if _, err := readModulePath(t.TempDir()); err == nil {
		t.Fatal("missing go.mod must not select a module implicitly")
	}
}

func TestCleanupInstrumentationPreservesReceiverSelection(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		earlyBound bool
	}{
		{"original", "go s.session.Close()", true},
		{"broken-closure", "go func() { s.session.Close() }()", false},
		{"fixed-closure", "originalSession := s.session; go func() { originalSession.Close() }()", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := []byte("package yubihsm\nfunc (s *SessionManager) swapSession() error { " + tc.body + "; s.session = replacement; return nil }")
			instrumented, err := instrumentCleanup(source)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(token.NewFileSet(), "manager.go", instrumented, 0)
			if err != nil {
				t.Fatalf("instrumentation produced invalid Go: %v\n%s", err, instrumented)
			}
			var cleanup *ast.GoStmt
			ast.Inspect(file, func(node ast.Node) bool {
				if stmt, ok := node.(*ast.GoStmt); ok {
					cleanup = stmt
				}
				return true
			})
			closure := cleanup.Call.Fun.(*ast.FuncLit)
			if _, ok := closure.Body.List[0].(*ast.DeferStmt); !ok {
				t.Fatal("completion hook must be installed before any goroutine work")
			}
			pause := closure.Body.List[1].(*ast.ExprStmt).X.(*ast.CallExpr).Fun.(*ast.Ident).Name
			if pause != "regressionPauseBeforeClose" {
				t.Fatalf("first operation must pause before receiver selection, got %q", pause)
			}
			if tc.earlyBound {
				if len(cleanup.Call.Args) != 1 {
					t.Fatal("direct method receiver must remain evaluated by the caller")
				}
				method, ok := cleanup.Call.Args[0].(*ast.SelectorExpr)
				if !ok || method.Sel.Name != "Close" {
					t.Fatal("direct call must pass the already-bound Close method to goroutine")
				}
			} else if len(cleanup.Call.Args) != 0 {
				t.Fatal("closure must retain its original late receiver selection")
			}
			if !strings.Contains(string(instrumented), "s.session = replacement") {
				t.Fatal("session publication was unexpectedly changed")
			}
		})
	}
}

func TestPrepareModuleFilesIsolatesHistoricalDependencies(t *testing.T) {
	const moduleSource = "module example.com/workspace\n\ngo 1.26.0\n\n// Keep the current manifest byte-for-byte.\nrequire example.com/other v1.0.0\n"
	const otherChecksum = "example.com/other v1.0.0 h1:unchanged\n"
	for _, ref := range []string{"", "historical-commit"} {
		t.Run("ref="+ref, func(t *testing.T) {
			root, dir := t.TempDir(), t.TempDir()
			originalSums := otherChecksum
			if ref != "" {
				// Existing matching checksums must not be duplicated by the overlay.
				originalSums += historicalCryptoChecksums[0] + "\n"
			}
			original := map[string]string{"go.mod": moduleSource, "go.sum": originalSums}
			for name, contents := range original {
				if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := prepareModuleFiles(root, dir, ref); err != nil {
				t.Fatal(err)
			}
			for name, contents := range original {
				workspace, err := os.ReadFile(filepath.Join(root, name))
				if err != nil || string(workspace) != contents {
					t.Fatalf("workspace %s was changed: %v", name, err)
				}
				copied, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if ref == "" {
					if string(copied) != contents {
						t.Fatalf("current snapshot %s differs from workspace", name)
					}
					continue
				}
				if name == "go.mod" {
					for _, want := range []string{"module example.com/workspace", "example.com/other v1.0.0", "golang.org/x/crypto v0.53.0", "github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815"} {
						if !bytes.Contains(copied, []byte(want)) {
							t.Fatalf("historical manifest lost %q: %s", want, copied)
						}
					}
				} else {
					for _, want := range append([]string{otherChecksum}, historicalCryptoChecksums...) {
						if bytes.Count(copied, []byte(want)) != 1 {
							t.Fatalf("historical sums must retain exactly one %q: %s", want, copied)
						}
					}
				}
			}
		})
	}
}

func TestHistoricalOverlayPreservesWorkspaceCryptoRequirement(t *testing.T) {
	for _, version := range []string{"v0.53.0", "v0.54.0"} {
		t.Run(version, func(t *testing.T) {
			root, dir := t.TempDir(), t.TempDir()
			requirement := "golang.org/x/crypto " + version + " // indirect"
			moduleSource := "module example.com/workspace\n\ngo 1.26.0\nrequire " + requirement + "\n"
			if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(moduleSource), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "go.sum"), nil, 0644); err != nil {
				t.Fatal(err)
			}
			if err := prepareModuleFiles(root, dir, "historical-commit"); err != nil {
				t.Fatal(err)
			}
			module, err := os.ReadFile(filepath.Join(dir, "go.mod"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(module, []byte(requirement)) || bytes.Count(module, []byte("golang.org/x/crypto")) != 1 {
				t.Fatalf("workspace requirement changed or duplicated: %s", module)
			}
		})
	}
}

func TestRegressionSupportIncludesMockAdapterWithoutReplacingHistoricalCode(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	support := map[string]string{
		"internal/mockhsm/mockhsm.go": "package mockhsm\nimport _ \"example.com/workspace/internal/cmac\"\n",
		"internal/cmac/cmac.go":       "package cmac\n",
		"internal/cmac/cmac_test.go":  "package cmac\n",
	}
	for name, contents := range support {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	const historicalChannel = "package securechannel\nimport _ \"github.com/enceve/crypto/cmac\"\n"
	path := filepath.Join(dir, "securechannel", "channel.go")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(historicalChannel), 0644); err != nil {
		t.Fatal(err)
	}
	if err := copyRegressionSupport(root, dir); err != nil {
		t.Fatal(err)
	}
	support["securechannel/channel.go"] = historicalChannel
	for name, contents := range support {
		actual, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil || string(actual) != contents {
			t.Fatalf("snapshot %s = %q, err=%v; want unchanged source %q", name, actual, err, contents)
		}
	}
}

func TestCleanupInstrumentationRejectsAmbiguousSource(t *testing.T) {
	for _, body := range []string{"return nil", "go s.session.Close(); go s.session.Close(); return nil"} {
		_, err := instrumentCleanup([]byte("package yubihsm\nfunc (s *SessionManager) swapSession() error { " + body + " }"))
		if err == nil {
			t.Fatal("unrecognized cleanup shape must fail instead of instrumenting an arbitrary goroutine")
		}
	}
}

func TestCleanupInstrumentationPreservesContextCleanup(t *testing.T) {
	const cleanupBody = `
		defer s.workers.Done()
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		originalSession.CloseContext(ctx)
	`
	source := []byte(`package yubihsm
import "context"
func (s *SessionManager) swapSession() error {
	return s.swapSessionContext(context.Background())
}
func (s *SessionManager) swapSessionContext(ctx context.Context) error {
	originalSession := s.session
	s.workers.Add(1)
	go func() {` + cleanupBody + `}()
	s.session = replacement
	return nil
}`)
	instrumented, err := instrumentCleanup(source)
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "manager.go", instrumented, 0)
	if err != nil {
		t.Fatalf("instrumentation produced invalid Go: %v\n%s", err, instrumented)
	}
	var cleanup *ast.GoStmt
	ast.Inspect(file, func(node ast.Node) bool {
		if stmt, ok := node.(*ast.GoStmt); ok {
			cleanup = stmt
		}
		return true
	})
	if cleanup == nil {
		t.Fatal("context cleanup goroutine disappeared")
	}
	closure := cleanup.Call.Fun.(*ast.FuncLit)
	completion := closure.Body.List[0].(*ast.DeferStmt).Call.Fun.(*ast.Ident).Name
	pause := closure.Body.List[1].(*ast.ExprStmt).X.(*ast.CallExpr).Fun.(*ast.Ident).Name
	if completion != "regressionNotifyAfterClose" || pause != "regressionPauseBeforeClose" {
		t.Fatal("hooks must surround all existing cleanup work, including worker completion")
	}
	if len(cleanup.Call.Args) != 0 || !bytes.Contains(instrumented, []byte(cleanupBody)) {
		t.Fatal("context, receiver selection, and worker completion must retain their original semantics")
	}
	if !bytes.Contains(instrumented, []byte("return s.swapSessionContext(context.Background())")) {
		t.Fatal("the legacy swap wrapper was unexpectedly changed")
	}

	// A cleanup in both methods must be rejected rather than silently selecting
	// one and leaving the other free to race with the regression assertions.
	ambiguous := bytes.Replace(source, []byte("return s.swapSessionContext(context.Background())"), []byte("go s.session.Close(); return s.swapSessionContext(context.Background())"), 1)
	if _, err := instrumentCleanup(ambiguous); err == nil {
		t.Fatal("cleanup in both swap methods must be rejected as ambiguous")
	}
}

func TestCleanupInstrumentationRecognizesRecoveryWrapper(t *testing.T) {
	source := []byte(`package yubihsm
func (s *SessionManager) swapSession() error { return s.swapSessionContext(ctx) }
func (s *SessionManager) swapSessionContext(ctx context.Context) error {
	return s.replaceSessionContext(ctx, nil, false)
}
func (s *SessionManager) replaceSessionContext(ctx context.Context, expected *SecureChannel, conditional bool) error {
	originalSession := s.session
	go func() { defer s.workers.Done(); originalSession.CloseContext(ctx) }()
	return nil
}`)
	instrumented, err := instrumentCleanup(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "manager.go", instrumented, 0); err != nil {
		t.Fatalf("instrumentation produced invalid Go: %v", err)
	}
	for _, hook := range []string{"regressionNotifyAfterClose()", "regressionPauseBeforeClose()"} {
		if bytes.Count(instrumented, []byte(hook)) != 1 {
			t.Fatalf("expected exactly one %s in recovery cleanup", hook)
		}
	}
	if !bytes.Contains(instrumented, []byte("return s.replaceSessionContext(ctx, nil, false)")) {
		t.Fatal("the swap wrapper was unexpectedly changed")
	}
}

func TestExpectedFailureRequiresTheIntendedAssertion(t *testing.T) {
	test := scenario{"TestRegression", "EXPECTED_REGRESSION"}
	events := func(action, output string) []byte {
		var data bytes.Buffer
		enc := json.NewEncoder(&data)
		for _, event := range []testEvent{
			{Action: "run", Test: test.Name},
			{Action: "output", Test: test.Name, Output: output},
			{Action: action, Test: test.Name},
		} {
			if err := enc.Encode(event); err != nil {
				t.Fatal(err)
			}
		}
		return data.Bytes()
	}
	exitFailure := errors.New("exit status 1")
	marker := "    manager_regression_test.go:70: EXPECTED_REGRESSION: wrong session\n"
	for _, tc := range []struct {
		name     string
		data     []byte
		err      error
		deadline error
		count    int
		want     bool
	}{
		{"target-assertion", events("fail", marker), exitFailure, nil, 1, true},
		{"build-failure", []byte("undefined: regressionBeforeClose\n"), exitFailure, nil, 1, false},
		{"unrelated-assertion", events("fail", "    manager_regression_test.go:71: unrelated failure\n"), exitFailure, nil, 1, false},
		{"target-plus-cleanup-failure", events("fail", marker+"    manager_regression_test.go:99: worker did not exit\n"), exitFailure, nil, 1, false},
		{"target-plus-race", events("fail", marker+"WARNING: DATA RACE\n"), exitFailure, nil, 1, false},
		{"target-plus-panic", events("fail", marker+"panic: hung worker\n"), exitFailure, nil, 1, false},
		{"skipped", events("skip", marker), nil, nil, 1, false},
		{"unexpected-pass", events("pass", marker), nil, nil, 1, false},
		{"missing-repeat", events("fail", marker), exitFailure, nil, 2, false},
		{"each-repeat-fails", append(events("fail", marker), events("fail", marker)...), exitFailure, nil, 2, true},
		{"one-repeat-passes", append(events("fail", marker), events("pass", "")...), exitFailure, nil, 2, false},
		{"process-timeout", events("fail", marker), exitFailure, context.DeadlineExceeded, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, verified, detail, _ := classify(tc.data, tc.err, tc.deadline, test, tc.count, "fail")
			if verified != tc.want {
				t.Fatalf("verified=%v, want %v; %s", verified, tc.want, detail)
			}
		})
	}
}

func TestArchiveExtractionRejectsEscapesAndLinks(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind byte
	}{
		{"../outside", tar.TypeReg},
		{"/outside", tar.TypeReg},
		{"link", tar.TypeSymlink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			w := tar.NewWriter(&data)
			if err := w.WriteHeader(&tar.Header{Name: tc.name, Typeflag: tc.kind, Linkname: "../outside"}); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := extractArchive(t.TempDir(), data.Bytes()); err == nil {
				t.Fatal("unsafe archive entry was accepted")
			}
		})
	}
}

func TestArchiveExtractionKeepsNestedFiles(t *testing.T) {
	var data bytes.Buffer
	w := tar.NewWriter(&data)
	const contents = "package example\n"
	if err := w.WriteHeader(&tar.Header{Name: "nested/example.go", Typeflag: tar.TypeReg, Size: int64(len(contents))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(contents)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := extractArchive(dir, data.Bytes()); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(filepath.Join(dir, "nested", "example.go"))
	if err != nil || string(actual) != contents {
		t.Fatalf("extracted file = %q, error = %v", actual, err)
	}
}

func TestArchiveExtractionAcceptsGitPAXMetadata(t *testing.T) {
	var data bytes.Buffer
	w := tar.NewWriter(&data)
	if err := w.WriteHeader(&tar.Header{
		Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader,
		PAXRecords: map[string]string{"comment": "892fb9b370f3cbb486fc1f53d4a1d89e9f552af0"},
	}); err != nil {
		t.Fatal(err)
	}
	const contents = "package yubihsm\n"
	if err := w.WriteHeader(&tar.Header{
		Name: "manager.go", Typeflag: tar.TypeReg, Size: int64(len(contents)),
		Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": "per-file metadata"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(contents)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := extractArchive(dir, data.Bytes()); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(filepath.Join(dir, "manager.go"))
	if err != nil || string(actual) != contents {
		t.Fatalf("extracted file = %q, error = %v", actual, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "manager.go" {
		t.Fatalf("PAX metadata must not create filesystem entries: %v", entries)
	}
}
