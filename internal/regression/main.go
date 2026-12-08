// Command regression runs the same manager tests against historical source
// snapshots. Expected failures must be assertions from the intended regression;
// build failures, skipped tests, crashes, and timeouts never count as evidence.
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type scenario struct {
	Name   string
	Marker string
}

var scenarios = []scenario{
	{"TestSwapStartsAndReleasesAfterFailure", "REGRESSION_SWAP_START"},
	{"TestSwapRejectsConcurrentAttempt", "REGRESSION_CONCURRENT_SWAP"},
	{"TestSwapClosesOriginalSession", "REGRESSION_WRONG_CLOSE"},
}

type revision struct {
	Label string
	Ref   string
	Fails map[string]bool
}

var revisions = []revision{
	{"certusone-original", "892fb9b370f3cbb486fc1f53d4a1d89e9f552af0", map[string]bool{
		"TestSwapRejectsConcurrentAttempt": true,
	}},
	{"certusone-latest", "dac1fd2bba1bb6c48514a94628edb8062bdd6a70", map[string]bool{
		"TestSwapRejectsConcurrentAttempt": true,
	}},
	{"before-atomic-guard", "d6bb8b75637aeeaa3761c83feff4199349ea29c1", map[string]bool{
		"TestSwapRejectsConcurrentAttempt": true,
		"TestSwapClosesOriginalSession":    true,
	}},
	{"inverted-atomic-guard", "d868464e7e66d3931458a8ff2e258d4157cb63e0", map[string]bool{
		"TestSwapStartsAndReleasesAfterFailure": true,
	}},
	{"corrected-atomic-guard", "ccca105f8d567a34cd1dc9aaeda8e72ac03fbcd0", map[string]bool{
		"TestSwapClosesOriginalSession": true,
	}},
	{"captured-original-session", "485ddfdcb96a2f36f099ffd8bee484b4efadda2e", nil},
	{"workspace", "", nil},
}

type result struct {
	Revision        string   `json:"revision"`
	Commit          string   `json:"commit"`
	Test            string   `json:"test"`
	Expected        string   `json:"expected"`
	Observed        string   `json:"observed"`
	Verified        bool     `json:"verified"`
	Command         []string `json:"command"`
	DurationSeconds float64  `json:"duration_seconds"`
	Detail          string   `json:"detail,omitempty"`
	Output          string   `json:"output"`
}

type report struct {
	StartedAt        time.Time `json:"started_at"`
	GoVersion        string    `json:"go_version"`
	WorkspaceHead    string    `json:"workspace_head"`
	WorkspaceModule  string    `json:"workspace_module"`
	Race             bool      `json:"race"`
	Count            int       `json:"count"`
	Instrumentations []string  `json:"instrumentations"`
	Results          []result  `json:"results"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	withRace := flag.Bool("race", false, "enable Go's race detector")
	count := flag.Int("count", 1, "repeat each test this many times")
	currentOnly := flag.Bool("current", false, "test only the current workspace")
	keep := flag.Bool("keep", false, "keep temporary source snapshots and raw test logs")
	jsonPath := flag.String("json", "", "write a machine-readable evidence report to this path")
	flag.Parse()
	if *count < 1 {
		return errors.New("-count must be positive")
	}
	rootBytes, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return fmt.Errorf("find repository: %w", err)
	}
	root := strings.TrimSpace(string(rootBytes))
	modulePath, err := readModulePath(root)
	if err != nil {
		return err
	}
	head, err := resolve(root, "HEAD")
	if err != nil {
		return err
	}
	version, err := exec.Command("go", "version").Output()
	if err != nil {
		return fmt.Errorf("read Go version: %w", err)
	}
	tmp, err := os.MkdirTemp("", "yubihsm-regression-")
	if err != nil {
		return err
	}
	if *keep {
		fmt.Printf("Temporary snapshots: %s\n", tmp)
	} else {
		// tmp is the absolute, uniquely created directory returned by MkdirTemp.
		defer os.RemoveAll(tmp)
	}
	r := report{
		StartedAt: time.Now().UTC(), GoVersion: strings.TrimSpace(string(version)),
		WorkspaceHead: head, WorkspaceModule: modulePath, Race: *withRace, Count: *count,
		Instrumentations: []string{
			"Historical source comes from git archive of each pinned commit; workspace source includes current tracked and untracked Go files.",
			"All snapshots use the workspace manager_regression_test.go, internal/mockhsm, and its internal/cmac adapter. Module files start from the workspace go.mod and go.sum, including the mock's Tink dependency.",
			"Historical snapshots retain the workspace x/crypto requirement, or add v0.53.0 when absent, and pin github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815 for unchanged historical PBKDF2 and CMAC imports. The PBKDF2 dependency baseline follows Tink compatibility instead of the former v0.14.0; current-workspace module files are copied unchanged.",
			fmt.Sprintf("Historical CertusOne and Indoff imports are normalized to the workspace module %s.", modulePath),
			"Cleanup goroutines receive test-only before/after scheduling hooks; direct go method calls retain caller-side receiver evaluation.",
		},
	}
	fmt.Println(r.GoVersion)
	fmt.Println("Using test-only cleanup hooks in temporary snapshots; repository production files remain unchanged.")
	failures := 0
	for _, rev := range revisions {
		if *currentOnly && rev.Ref != "" {
			continue
		}
		commit := head
		if rev.Ref != "" {
			commit, err = resolve(root, rev.Ref)
			if err != nil {
				return err
			}
		}
		dir := filepath.Join(tmp, rev.Label)
		if err := prepare(root, dir, rev.Ref, modulePath); err != nil {
			return fmt.Errorf("prepare %s: %w", rev.Label, err)
		}
		for _, test := range scenarios {
			// The inverted guard prevents setup of the other scenarios entirely.
			// Its startup assertion is the specific regression this revision tests.
			if rev.Label == "inverted-atomic-guard" && test.Name != scenarios[0].Name {
				continue
			}
			res := execute(dir, rev, commit, test, *count, *withRace)
			r.Results = append(r.Results, res)
			status := "PASS"
			if res.Expected == "fail" && res.Verified {
				status = "EXPECTED FAIL"
			}
			if !res.Verified {
				status = "UNEXPECTED"
				failures++
			}
			fmt.Printf("%-13s %-26s %.7s %s\n", status, rev.Label, commit, test.Name)
			if !res.Verified {
				fmt.Printf("  %s\n%s\n", res.Detail, res.Output)
			}
			if err := os.WriteFile(filepath.Join(dir, test.Name+".log"), []byte(res.Output), 0600); err != nil {
				return err
			}
		}
	}
	if *jsonPath != "" {
		data, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(*jsonPath), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(*jsonPath, append(data, '\n'), 0644); err != nil {
			return err
		}
		fmt.Printf("Evidence report: %s\n", *jsonPath)
	}
	if failures != 0 {
		return fmt.Errorf("%d of %d comparisons did not match the expected regression", failures, len(r.Results))
	}
	fmt.Printf("Verified %d comparisons, each repeated %d time(s). Expected failures are confirmed regressions, not a failing runner.\n", len(r.Results), *count)
	return nil
}

func resolve(root, ref string) (string, error) {
	cmd := exec.Command("git", "rev-parse", "--verify", ref+"^{commit}")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("resolve revision %q (full repository history is required): %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Ask Go to parse go.mod rather than duplicating its quoting and comment rules.
// The JSON-only form of mod edit does not modify the file or fetch dependencies.
func readModulePath(root string) (string, error) {
	cmd := exec.Command("go", "mod", "edit", "-json")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	data, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("read workspace go.mod: %w", err)
	}
	var mod struct {
		Module *struct{ Path string }
	}
	if err := json.Unmarshal(data, &mod); err != nil {
		return "", fmt.Errorf("parse workspace module: %w", err)
	}
	if mod.Module == nil || mod.Module.Path == "" {
		return "", errors.New("workspace go.mod has no module path")
	}
	return mod.Module.Path, nil
}

// Only import literals are rewritten. Documentation, runtime strings, aliases,
// and imports from similarly named third-party modules retain their source text.
func normalizeImports(source []byte, modulePath string) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "source.go", source, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	result := source
	// Replace from the end so offsets in the original source remain valid.
	for i := len(file.Imports) - 1; i >= 0; i-- {
		literal := file.Imports[i].Path
		path, err := strconv.Unquote(literal.Value)
		if err != nil {
			return nil, err
		}
		normalized := path
		for _, original := range []string{"github.com/certusone/yubihsm-go", "github.com/indoff/yubihsm-go"} {
			if path == original || strings.HasPrefix(path, original+"/") {
				normalized = modulePath + strings.TrimPrefix(path, original)
				break
			}
		}
		if normalized != path {
			start, end := fset.Position(literal.Pos()).Offset, fset.Position(literal.End()).Offset
			result = append(append(append([]byte{}, result[:start]...), strconv.Quote(normalized)...), result[end:]...)
		}
	}
	return result, nil
}

func prepare(root, dir, ref, modulePath string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if ref == "" {
		cmd := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z")
		cmd.Dir = root
		paths, err := cmd.Output()
		if err != nil {
			return err
		}
		for _, path := range strings.Split(string(paths), "\x00") {
			if strings.HasSuffix(path, ".go") || path == "go.mod" || path == "go.sum" {
				if err := copyFile(filepath.Join(root, path), filepath.Join(dir, path)); err != nil {
					return err
				}
			}
		}
	} else {
		cmd := exec.Command("git", "archive", "--format=tar", ref)
		cmd.Dir = root
		archive, err := cmd.Output()
		if err != nil {
			return err
		}
		if err := extractArchive(dir, archive); err != nil {
			return err
		}
	}
	if err := prepareModuleFiles(root, dir, ref); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(root, "manager_regression_test.go"), filepath.Join(dir, "manager_regression_test.go")); err != nil {
		return err
	}
	if err := copyRegressionSupport(root, dir); err != nil {
		return err
	}
	if err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		normalized, err := normalizeImports(data, modulePath)
		if err != nil {
			return fmt.Errorf("normalize imports in %s: %w", path, err)
		}
		if !bytes.Equal(data, normalized) {
			return os.WriteFile(path, normalized, 0644)
		}
		return nil
	}); err != nil {
		return err
	}
	managerPath := filepath.Join(dir, "manager.go")
	source, err := os.ReadFile(managerPath)
	if err != nil {
		return err
	}
	instrumented, err := instrumentCleanup(source)
	if err != nil {
		return err
	}
	if err := os.WriteFile(managerPath, instrumented, 0644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "regression_instrumented_test.go"), []byte("package yubihsm\n\nfunc init() { regressionCloseHookInstalled = true }\n"), 0644)
}

// The current mock and its cryptographic adapter travel together. Historical
// production packages retain their original implementations and dependencies.
func copyRegressionSupport(root, dir string) error {
	for _, name := range []string{"mockhsm", "cmac"} {
		if err := filepath.WalkDir(filepath.Join(root, "internal", name), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			return copyFile(path, filepath.Join(dir, rel))
		}); err != nil {
			return err
		}
	}
	return nil
}

// Historical production sources retain their original PBKDF2 and CMAC imports.
// PBKDF2 uses the Tink-compatible module graph; CMAC retains its original version.
var historicalCryptoRequirements = []string{
	"golang.org/x/crypto@v0.53.0",
	"github.com/enceve/crypto@v0.0.0-20160707101852-34d48bb93815",
}

var historicalCryptoChecksums = []string{
	"golang.org/x/crypto v0.53.0 h1:QZ4Muo8THX6CizN2vPPd5fBGHyogrdK9fG4wLPFUsto=",
	"golang.org/x/crypto v0.53.0/go.mod h1:DNLU434OwVakk9PzuwV8w62mAJpRJL3vsgcfp4Qnsio=",
	"github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815 h1:D22EM5TeYZJp43hGDx6dUng8mvtyYbB9BnE3+BmJR1Q=",
	"github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815/go.mod h1:wYFFK4LYXbX7j+76mOq7aiC/EAw2S22CrzPHqgsisPw=",
}

func prepareModuleFiles(root, dir, ref string) error {
	for _, name := range []string{"go.mod", "go.sum"} {
		if err := copyFile(filepath.Join(root, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	if ref == "" {
		return nil
	}
	// Keep the workspace's selected x/crypto requirement when one is already
	// present, including an upgraded version or its indirect classification.
	read := exec.Command("go", "mod", "edit", "-json")
	read.Dir = dir
	read.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	definition, err := read.Output()
	if err != nil {
		return fmt.Errorf("read snapshot module requirements: %w", err)
	}
	var mod struct {
		Require []struct{ Path string }
	}
	if err := json.Unmarshal(definition, &mod); err != nil {
		return fmt.Errorf("parse snapshot module requirements: %w", err)
	}
	hasWorkspaceCrypto := false
	for _, dependency := range mod.Require {
		if dependency.Path == "golang.org/x/crypto" {
			hasWorkspaceCrypto = true
		}
	}
	// mod edit only changes the temporary manifest; it does not fetch modules.
	args := []string{"mod", "edit"}
	for _, requirement := range historicalCryptoRequirements {
		if strings.HasPrefix(requirement, "golang.org/x/crypto@") && hasWorkspaceCrypto {
			continue
		}
		args = append(args, "-require="+requirement)
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("add historical cryptographic dependencies: %w\n%s", err, output)
	}
	path := filepath.Join(dir, "go.sum")
	sums, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	known := make(map[string]string)
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 {
			known[fields[0]+" "+fields[1]] = fields[2]
		}
	}
	for _, line := range historicalCryptoChecksums {
		fields := strings.Fields(line)
		key := fields[0] + " " + fields[1]
		if existing, ok := known[key]; ok {
			if existing != fields[2] {
				return fmt.Errorf("historical dependency checksum conflicts with workspace: %s", key)
			}
			continue
		}
		if len(sums) != 0 && sums[len(sums)-1] != '\n' {
			sums = append(sums, '\n')
		}
		sums = append(sums, line+"\n"...)
	}
	return os.WriteFile(path, sums, 0644)
}

func extractArchive(dir string, data []byte) error {
	r := tar.NewReader(bytes.NewReader(data))
	for {
		header, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// git archive writes the commit ID in a global PAX comment. This is
		// metadata, not a filesystem entry. Reader consumes per-file PAX
		// headers itself; their resulting file paths are still checked below.
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := filepath.FromSlash(header.Name)
		if filepath.IsAbs(name) || filepath.VolumeName(name) != "" || strings.HasPrefix(name, string(filepath.Separator)) || strings.Contains(name, ":") {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		target := filepath.Join(dir, name)
		rel, err := filepath.Rel(dir, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(file, r)
			closeErr := file.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			return fmt.Errorf("unsupported archive entry %q (type %d)", header.Name, header.Typeflag)
		}
	}
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return err
	}
	return os.WriteFile(to, data, 0644)
}

// instrumentCleanup changes scheduling only. In particular, the original
// direct go call must still bind its method receiver in the calling goroutine.
func instrumentCleanup(source []byte) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "manager.go", source, 0)
	if err != nil {
		return nil, err
	}
	var candidates []*ast.GoStmt
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || (fn.Name.Name != "swapSession" && fn.Name.Name != "swapSessionContext" && fn.Name.Name != "replaceSessionContext") {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			goStmt, ok := node.(*ast.GoStmt)
			if !ok {
				return true
			}
			hasClose := false
			ast.Inspect(goStmt.Call, func(inner ast.Node) bool {
				call, ok := inner.(*ast.CallExpr)
				if ok {
					selector, ok := call.Fun.(*ast.SelectorExpr)
					if ok && (selector.Sel.Name == "Close" || selector.Sel.Name == "CloseContext") {
						hasClose = true
					}
				}
				return true
			})
			if hasClose {
				candidates = append(candidates, goStmt)
			}
			return false
		})
	}
	if len(candidates) != 1 {
		return nil, fmt.Errorf("expected exactly one cleanup goroutine in the session swap methods, found %d", len(candidates))
	}
	stmt := candidates[0]
	hook := "\n\t\t\tdefer regressionNotifyAfterClose()\n\t\t\tregressionPauseBeforeClose()\n"
	if fn, ok := stmt.Call.Fun.(*ast.FuncLit); ok {
		offset := fset.Position(fn.Body.Lbrace).Offset + 1
		return append(append(append([]byte{}, source[:offset]...), []byte(hook)...), source[offset:]...), nil
	}
	selector, ok := stmt.Call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Close" || len(stmt.Call.Args) != 0 {
		return nil, errors.New("unrecognized direct cleanup call")
	}
	start, end := fset.Position(stmt.Pos()).Offset, fset.Position(stmt.End()).Offset
	receiverStart, receiverEnd := fset.Position(selector.Pos()).Offset, fset.Position(selector.End()).Offset
	replacement := "go func(closeSession func() error) {" + hook + "\t\t\tcloseSession()\n\t\t}(" + string(source[receiverStart:receiverEnd]) + ")"
	return append(append(append([]byte{}, source[:start]...), []byte(replacement)...), source[end:]...), nil
}

type testEvent struct {
	Action string
	Test   string
	Output string
}

var assertionDiagnostic = regexp.MustCompile(`(?m)^\s+[^\r\n:]+\.go:\d+: (.*)$`)

func execute(dir string, rev revision, commit string, test scenario, count int, race bool) result {
	expected := "pass"
	if rev.Fails[test.Name] {
		expected = "fail"
	}
	limit := time.Duration(count)*20*time.Second + time.Minute
	args := []string{"test", "-json", fmt.Sprintf("-count=%d", count), "-timeout=" + limit.String(), "-run", "^" + test.Name + "$"}
	if race {
		args = append(args, "-race")
	}
	args = append(args, ".")
	ctx, cancel := context.WithTimeout(context.Background(), limit+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	// Inherited workspaces or GOFLAGS must not redirect the historical package
	// to another checkout or select a different set of tests.
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	start := time.Now()
	output, runErr := cmd.CombinedOutput()
	res := result{
		Revision: rev.Label, Commit: commit, Test: test.Name,
		Expected: expected, Command: append([]string{"go"}, args...), DurationSeconds: time.Since(start).Seconds(),
	}
	res.Observed, res.Verified, res.Detail, res.Output = classify(output, runErr, ctx.Err(), test, count, expected)
	return res
}

func classify(raw []byte, runErr, contextErr error, test scenario, count int, expected string) (string, bool, string, string) {
	var text strings.Builder
	var runOutput strings.Builder
	completed, matches := 0, 0
	observed := "not-run"
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		var event testEvent
		if err := json.Unmarshal(line, &event); err != nil {
			if len(line) != 0 {
				text.Write(line)
				text.WriteByte('\n')
			}
			continue
		}
		text.WriteString(event.Output)
		if event.Test != test.Name {
			continue
		}
		if event.Action == "run" {
			runOutput.Reset()
		}
		runOutput.WriteString(event.Output)
		if event.Action == "pass" || event.Action == "fail" || event.Action == "skip" {
			completed++
			observed = event.Action
			if event.Action == expected && (expected == "pass" || strings.Contains(runOutput.String(), test.Marker)) {
				matches++
			}
		}
	}
	if contextErr != nil {
		return "timeout", false, "test process exceeded its deadline", text.String()
	}
	if strings.Contains(text.String(), "panic:") || strings.Contains(text.String(), "fatal error:") {
		return observed, false, "test process panicked or aborted", text.String()
	}
	if strings.Contains(text.String(), "WARNING: DATA RACE") || strings.Contains(text.String(), "race detected during execution of test") {
		return observed, false, "race detector reported an additional failure", text.String()
	}
	if expected == "fail" {
		for _, diagnostic := range assertionDiagnostic.FindAllStringSubmatch(text.String(), -1) {
			if !strings.Contains(diagnostic[1], test.Marker) {
				return observed, false, "unrelated assertion diagnostic: " + diagnostic[1], text.String()
			}
		}
	}
	if completed != count || matches != count {
		return observed, false, fmt.Sprintf("expected %d %s result(s) with the specific assertion marker; observed %d completed, %d matched", count, expected, completed, matches), text.String()
	}
	if expected == "pass" && runErr != nil {
		return observed, false, fmt.Sprintf("test passed but process failed: %v", runErr), text.String()
	}
	if expected == "fail" && runErr == nil {
		return observed, false, "expected a nonzero test process exit", text.String()
	}
	return observed, true, "", text.String()
}
