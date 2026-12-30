package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/fugare/fugare/"

type parsedFile struct {
	path string
	file *ast.File
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above %s", file)
		}
		dir = parent
	}
}

func productionGoFiles(t *testing.T, root, relDir string) []parsedFile {
	t.Helper()
	dir := filepath.Join(root, relDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", relDir, err)
	}
	fset := token.NewFileSet()
	var out []parsedFile
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(dir, name)
		file, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", full, err)
		}
		out = append(out, parsedFile{
			path: filepath.ToSlash(filepath.Join(relDir, name)),
			file: file,
		})
	}
	if len(out) == 0 {
		t.Fatalf("no production Go files in %s", relDir)
	}
	return out
}

func TestBoundaryImportsAndAudit(t *testing.T) {
	root := repoRoot(t)
	boundaries := []struct {
		pkg       string
		forbidden []string
	}{
		{"internal/api", []string{"internal/store", "internal/ai", "internal/decision", "internal/hub", "internal/audit"}},
		{"internal/hub", []string{"internal/store", "internal/decision"}},
		{"internal/application", []string{"internal/hub"}},
		{"internal/ai", []string{"internal/store", "internal/outbox", "internal/audit", "internal/application"}},
	}
	filesByPkg := make(map[string][]parsedFile, len(boundaries))
	for _, b := range boundaries {
		files := productionGoFiles(t, root, b.pkg)
		filesByPkg[b.pkg] = files
		for _, f := range files {
			for _, imp := range f.file.Imports {
				importPath, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatalf("%s: parse import %q: %v", f.path, imp.Path.Value, err)
				}
				for _, forbidden := range b.forbidden {
					full := modulePrefix + forbidden
					if importPath == full || strings.HasPrefix(importPath, full+"/") {
						t.Errorf("%s: production code in %s imports forbidden %s", f.path, b.pkg, importPath)
					}
				}
			}
		}
	}

	for _, f := range productionGoFiles(t, root, "internal/store") {
		checkNoAuditActionIdentifiers(t, f)
		if path.Base(f.path) == "audit.go" {
			continue
		}
		for _, decl := range f.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var hasWithTx, hasAuditWrite bool
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch calledName(call) {
				case "WithTx":
					hasWithTx = true
				case "appendAudit", "AppendAudit", "AppendAuditOnce":
					hasAuditWrite = true
				}
				return true
			})
			if hasWithTx && hasAuditWrite {
				t.Errorf("%s: function %s combines WithTx with an audit write", f.path, fn.Name.Name)
			}
		}
	}

	for _, f := range filesByPkg["internal/api"] {
		checkNoAuditActionIdentifiers(t, f)
		ast.Inspect(f.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				switch x.Name.Name {
				case "appendAudit", "AppendAudit", "AppendAuditOnce":
					t.Errorf("%s: API production code defines audit helper %s", f.path, x.Name.Name)
				}
			case *ast.CallExpr:
				switch calledName(x) {
				case "appendAudit", "AppendAudit", "AppendAuditOnce":
					t.Errorf("%s: API production code calls %s directly", f.path, calledName(x))
				}
			case *ast.CompositeLit:
				if isAuditEntryType(x.Type) {
					t.Errorf("%s: API production code constructs an audit entry directly", f.path)
				}
			}
			return true
		})
	}
}

func TestApplicationExportedAPIsDoNotLeakStoreTypes(t *testing.T) {
	root := repoRoot(t)
	for _, f := range productionGoFiles(t, root, "internal/application") {
		alias := importAlias(f.file, "internal/store")
		if alias == "" || alias == "_" || alias == "." {
			continue
		}
		for _, decl := range f.file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || !ts.Name.IsExported() {
						continue
					}
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, field := range st.Fields.List {
						if exprUsesIdent(field.Type, alias) {
							names := make([]string, 0, len(field.Names))
							for _, n := range field.Names {
								names = append(names, n.Name)
							}
							if len(names) == 0 || anyExported(names) {
								t.Errorf("%s: exported field %v of %s leaks store type", f.path, names, ts.Name.Name)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if d.Name == nil || !d.Name.IsExported() || d.Type.Results == nil {
					continue
				}
				for _, result := range d.Type.Results.List {
					if exprUsesIdent(result.Type, alias) {
						t.Errorf("%s: exported %s returns a store type", f.path, d.Name.Name)
					}
				}
			}
		}
	}
}

func importAlias(file *ast.File, relImport string) string {
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if importPath != modulePrefix+relImport {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return path.Base(relImport)
	}
	return ""
}

func exprUsesIdent(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if ident, ok := sel.X.(*ast.Ident); ok && ident.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func anyExported(names []string) bool {
	for _, name := range names {
		if ast.IsExported(name) {
			return true
		}
	}
	return false
}

func checkNoAuditActionIdentifiers(t *testing.T, f parsedFile) {
	t.Helper()
	ast.Inspect(f.file, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if strings.HasPrefix(ident.Name, "AuditAction") {
			t.Errorf("%s: production code references audit action identifier %s", f.path, ident.Name)
		}
		return true
	})
}

func calledName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	case *ast.ParenExpr:
		if inner, ok := fn.X.(*ast.Ident); ok {
			return inner.Name
		}
		if inner, ok := fn.X.(*ast.SelectorExpr); ok {
			return inner.Sel.Name
		}
	}
	return ""
}

func isAuditEntryType(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "AuditEntry"
	case *ast.SelectorExpr:
		return x.Sel.Name == "AuditEntry"
	case *ast.StarExpr:
		return isAuditEntryType(x.X)
	}
	return false
}
