package db

// SQL prepare check: every SQL statement the Go code hands to pgx is
// extracted from the source (go/ast + go/types, stdlib only) and prepared
// against a freshly migrated database. Postgres type-checks a statement at
// Parse time, so this catches untyped parameters (SQLSTATE 42P18), a
// parameter used with two different types (e.g. "operator does not exist:
// text = inet"), unknown columns and similar errors without executing
// anything.
//
// TestSQLStatementsResolve runs everywhere (no database needed) and fails
// when a new statement cannot be resolved statically and is not explained
// in sqlcheckAllow / sqlcheckSubst.
// TestSQLStatementsPrepare needs NV_TEST_DB_URL pointing at a Postgres
// server where the user may create databases, e.g.
//   NV_TEST_DB_URL=postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable

import (
	"context"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// sqlcheckAllow lists functions ("file:func") in which SQL is built from
// parts that cannot be resolved statically. Each entry needs a reason; an
// entry that no longer matches anything fails the test so the list stays
// honest.
var sqlcheckAllow = map[string]string{
	"internal/db/db.go:Migrate":                              "runs migration files; they are applied by TestSQLStatementsPrepare itself",
	"internal/httpapi/handlers_views.go:Server.dashboard":    "issue queries are wrapped with issueKey()/fmt.Sprintf at runtime; the plain item queries are checked via the checks table",
	"internal/httpapi/handlers_assets.go:Server.listAssets":  "filters with ? placeholders are numbered by add() at runtime; the static filters are checked one at a time",
	"internal/httpapi/handlers_dns.go:Server.listDNS":        "filters with parameters are numbered by arg() at runtime; the static filters are checked one at a time",
	"internal/httpapi/handlers_vulns.go:Server.listVulns":    "filters with parameters are numbered by arg() at runtime; the static filters are checked one at a time",
	"internal/httpapi/handlers_assets.go:Server.createAsset": "column list and $n placeholders are built from the request fields",
	"internal/httpapi/handlers_assets.go:Server.updateAsset": "SET list and $n placeholders are built from the request fields",
	"internal/httpapi/handlers_dns.go:Server.updateDNS":      "SET list and $n placeholders are built from the request fields",
}

// sqlcheckSubst replaces runtime expressions ("file:func: source text") with
// a representative value so the surrounding statement can still be checked.
var sqlcheckSubst = map[string]string{
	"internal/httpapi/handlers_assets.go:Server.listAssets: strconv.Itoa(len(args)-1)":  "1",
	"internal/httpapi/handlers_assets.go:Server.listAssets: strconv.Itoa(len(args))":    "2",
	`internal/httpapi/handlers_csv.go:Server.importAssets: fmt.Sprintf("sp%d", line)`:   "sp1",
	`internal/httpapi/handlers_csv.go:Server.importPrefixes: fmt.Sprintf("sp%d", line)`: "sp1",
}

const maxVariants = 512

type sqlStmt struct {
	sql string
	pos string
}

type unresolved struct {
	key, pos, src string
}

type pkgInfo struct {
	files  []*ast.File
	info   *types.Info
	defs   map[types.Object][]def
	params map[types.Object]paramRef
	calls  map[types.Object][]*ast.CallExpr
}

type defKind int

const (
	defSet defKind = iota
	defAdd
	defAppend
	defRange
)

type def struct {
	kind  defKind
	exprs []ast.Expr
}

type paramRef struct {
	fn  types.Object
	idx int
}

type sqlResolver struct {
	root     string
	fset     *token.FileSet
	src      map[string][]byte
	unres    []unresolved
	visiting map[types.Object]bool
	usedSub  map[string]bool
}

type nopImporter struct{}

func (nopImporter) Import(path string) (*types.Package, error) {
	return nil, fmt.Errorf("not loaded: %s", path)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// collectSQL parses all non-test Go packages below internal/ and cmd/ and
// returns every statement variant passed to Exec/Query/QueryRow.
func collectSQL(t *testing.T) ([]sqlStmt, []unresolved, map[string]bool) {
	t.Helper()
	r := &sqlResolver{root: repoRoot(t), fset: token.NewFileSet(), src: map[string][]byte{}, visiting: map[types.Object]bool{}, usedSub: map[string]bool{}}
	dirs := map[string][]string{}
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(r.root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				dirs[filepath.Dir(path)] = append(dirs[filepath.Dir(path)], path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	keys := make([]string, 0, len(dirs))
	for k := range dirs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []sqlStmt
	for _, dir := range keys {
		p := r.loadPkg(t, dirs[dir])
		for _, f := range p.files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "Exec" && sel.Sel.Name != "Query" && sel.Sel.Name != "QueryRow") {
					return true
				}
				for _, s := range r.sources(p, call.Args[1], call.Pos()) {
					for _, v := range r.eval(p, s.expr) {
						out = append(out, sqlStmt{sql: v, pos: r.pos(s.at)})
					}
				}
				return true
			})
		}
	}
	return out, r.unres, r.usedSub
}

func (r *sqlResolver) loadPkg(t *testing.T, paths []string) *pkgInfo {
	t.Helper()
	sort.Strings(paths)
	p := &pkgInfo{defs: map[types.Object][]def{}, params: map[types.Object]paramRef{}, calls: map[types.Object][]*ast.CallExpr{}}
	for _, path := range paths {
		body, err := os.ReadFile(path) // #nosec G304 -- paths come from walking the repository
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(r.fset, path, body, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		r.src[path] = body
		p.files = append(p.files, f)
	}
	p.info = &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	// Imports are not loaded; the resulting type errors do not matter, only
	// identifier resolution inside the package is used.
	conf := types.Config{Importer: nopImporter{}, Error: func(error) {}}
	_, _ = conf.Check(p.files[0].Name.Name, r.fset, p.files, p.info)

	obj := func(id *ast.Ident) types.Object {
		if o := p.info.Defs[id]; o != nil {
			return o
		}
		return p.info.Uses[id]
	}
	addParams := func(fn types.Object, ft *ast.FuncType) {
		if fn == nil || ft.Params == nil {
			return
		}
		i := 0
		for _, field := range ft.Params.List {
			for _, name := range field.Names {
				if o := p.info.Defs[name]; o != nil {
					p.params[o] = paramRef{fn: fn, idx: i}
				}
				i++
			}
			if len(field.Names) == 0 {
				i++
			}
		}
	}
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				addParams(p.info.Defs[n.Name], n.Type)
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok || len(n.Lhs) != len(n.Rhs) {
						continue
					}
					o := obj(id)
					if o == nil {
						continue
					}
					rhs := n.Rhs[i]
					switch n.Tok {
					case token.ADD_ASSIGN:
						p.defs[o] = append(p.defs[o], def{kind: defAdd, exprs: []ast.Expr{rhs}})
					case token.DEFINE, token.ASSIGN:
						if c, ok := rhs.(*ast.CallExpr); ok && isIdent(c.Fun, "append") && len(c.Args) > 0 {
							p.defs[o] = append(p.defs[o], def{kind: defAppend, exprs: c.Args[1:]})
							continue
						}
						if fl, ok := rhs.(*ast.FuncLit); ok {
							addParams(o, fl.Type)
						}
						p.defs[o] = append(p.defs[o], def{kind: defSet, exprs: []ast.Expr{rhs}})
					}
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if o := p.info.Defs[name]; o != nil && i < len(n.Values) {
						p.defs[o] = append(p.defs[o], def{kind: defSet, exprs: []ast.Expr{n.Values[i]}})
					}
				}
			case *ast.RangeStmt:
				if id, ok := n.Value.(*ast.Ident); ok {
					if o := obj(id); o != nil {
						p.defs[o] = append(p.defs[o], def{kind: defRange, exprs: []ast.Expr{n.X}})
					}
				}
			case *ast.CallExpr:
				if o := calleeObj(p, n.Fun); o != nil {
					p.calls[o] = append(p.calls[o], n)
				}
			}
			return true
		})
	}
	return p
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func calleeObj(p *pkgInfo, fun ast.Expr) types.Object {
	for {
		switch f := fun.(type) {
		case *ast.ParenExpr:
			fun = f.X
		case *ast.IndexExpr:
			fun = f.X
		case *ast.IndexListExpr:
			fun = f.X
		case *ast.Ident:
			return p.info.Uses[f]
		case *ast.SelectorExpr:
			return p.info.Uses[f.Sel]
		default:
			return nil
		}
	}
}

func (r *sqlResolver) pos(p token.Pos) string {
	ps := r.fset.Position(p)
	rel, err := filepath.Rel(r.root, ps.Filename)
	if err != nil {
		rel = ps.Filename
	}
	return filepath.ToSlash(rel) + ":" + strconv.Itoa(ps.Line)
}

// funcKey returns "file:func" for the function declaration enclosing pos.
func (r *sqlResolver) funcKey(p *pkgInfo, pos token.Pos) string {
	ps := r.fset.Position(pos)
	rel, _ := filepath.Rel(r.root, ps.Filename)
	name := "?"
	for _, f := range p.files {
		if f.Pos() > pos || pos > f.End() {
			continue
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || pos < fd.Pos() || pos > fd.End() {
				continue
			}
			name = fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				typ := fd.Recv.List[0].Type
				if st, ok := typ.(*ast.StarExpr); ok {
					typ = st.X
				}
				if id, ok := typ.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
		}
	}
	return filepath.ToSlash(rel) + ":" + name
}

func (r *sqlResolver) srcText(e ast.Node) string {
	ps, pe := r.fset.Position(e.Pos()), r.fset.Position(e.End())
	return string(r.src[ps.Filename][ps.Offset:pe.Offset])
}

func (r *sqlResolver) fail(p *pkgInfo, e ast.Node, why string) {
	r.unres = append(r.unres, unresolved{key: r.funcKey(p, e.Pos()), pos: r.pos(e.Pos()), src: why + ": " + r.srcText(e)})
}

type source struct {
	expr ast.Expr
	at   token.Pos
}

// sources follows a SQL argument that is a parameter of a helper (like
// list[T]/one[T]) to each call site of that helper.
func (r *sqlResolver) sources(p *pkgInfo, e ast.Expr, at token.Pos) []source {
	id, ok := e.(*ast.Ident)
	if !ok {
		return []source{{e, at}}
	}
	ref, ok := p.params[p.info.Uses[id]]
	if !ok {
		return []source{{e, at}}
	}
	var out []source
	for _, c := range p.calls[ref.fn] {
		if ref.idx < len(c.Args) {
			out = append(out, r.sources(p, c.Args[ref.idx], c.Pos())...)
		}
	}
	if len(out) == 0 {
		r.fail(p, e, "parameter without call sites in its package")
	}
	return out
}

func (r *sqlResolver) eval(p *pkgInfo, e ast.Expr) []string {
	if v, ok := sqlcheckSubst[r.funcKey(p, e.Pos())+": "+r.srcText(e)]; ok {
		r.usedSub[r.funcKey(p, e.Pos())+": "+r.srcText(e)] = true
		return []string{v}
	}
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			if s, err := strconv.Unquote(e.Value); err == nil {
				return []string{s}
			}
		}
	case *ast.ParenExpr:
		return r.eval(p, e.X)
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return r.cross(p, e, r.eval(p, e.X), r.eval(p, e.Y))
		}
	case *ast.Ident:
		return r.evalIdent(p, e)
	case *ast.CallExpr:
		// strings.Join(conds, sep): check each condition on its own.
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && isIdent(sel.X, "strings") && sel.Sel.Name == "Join" && len(e.Args) == 2 {
			return r.elems(p, e.Args[0])
		}
	}
	r.fail(p, e, "unresolvable")
	return nil
}

func (r *sqlResolver) cross(p *pkgInfo, at ast.Node, a, b []string) []string {
	if len(a)*len(b) > maxVariants {
		r.fail(p, at, "too many variants")
		return nil
	}
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

func (r *sqlResolver) evalIdent(p *pkgInfo, id *ast.Ident) []string {
	o := p.info.Uses[id]
	if o == nil {
		o = p.info.Defs[id]
	}
	if c, ok := o.(*types.Const); ok && c.Val().Kind() == constant.String {
		return []string{constant.StringVal(c.Val())}
	}
	if o == nil || r.visiting[o] {
		r.fail(p, id, "unresolvable")
		return nil
	}
	if _, ok := p.params[o]; ok {
		var out []string
		for _, s := range r.sources(p, id, id.Pos()) {
			out = append(out, r.eval(p, s.expr)...)
		}
		return out
	}
	r.visiting[o] = true
	defer delete(r.visiting, o)
	var vals []string
	var adds []ast.Expr
	for _, d := range p.defs[o] {
		switch d.kind {
		case defSet:
			vals = append(vals, r.eval(p, d.exprs[0])...)
		case defRange:
			vals = append(vals, r.elems(p, d.exprs[0])...)
		case defAdd:
			adds = append(adds, d.exprs[0])
		case defAppend:
			r.fail(p, id, "string built with append")
		}
	}
	if len(vals) == 0 && len(p.defs[o]) == 0 {
		r.fail(p, id, "no assignment found")
	}
	// Each `x += part` may or may not have run.
	for _, a := range adds {
		vals = append(vals, r.cross(p, a, vals, r.eval(p, a))...)
	}
	return dedupe(vals)
}

// elems returns the string elements of a slice literal, a range expression
// or a slice variable built with literals and append.
func (r *sqlResolver) elems(p *pkgInfo, e ast.Expr) []string {
	switch e := e.(type) {
	case *ast.CompositeLit:
		var out []string
		for _, el := range e.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				el = kv.Value
			}
			out = append(out, r.eval(p, el)...)
		}
		return out
	case *ast.Ident:
		o := p.info.Uses[e]
		if o == nil || r.visiting[o] {
			break
		}
		r.visiting[o] = true
		defer delete(r.visiting, o)
		var out []string
		for _, d := range p.defs[o] {
			switch d.kind {
			case defSet:
				out = append(out, r.elems(p, d.exprs[0])...)
			case defAppend:
				for _, x := range d.exprs {
					out = append(out, r.eval(p, x)...)
				}
			default:
				r.fail(p, e, "unsupported slice construction")
			}
		}
		return out
	}
	r.fail(p, e, "unresolvable slice")
	return nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func TestSQLStatementsResolve(t *testing.T) {
	stmts, unres, usedSub := collectSQL(t)
	if len(stmts) < 100 {
		t.Fatalf("only %d statements found; the extractor is probably broken", len(stmts))
	}
	allowed := map[string]bool{}
	for _, u := range unres {
		if _, ok := sqlcheckAllow[u.key]; ok {
			allowed[u.key] = true
			continue
		}
		t.Errorf("%s (%s): SQL cannot be resolved statically (%s); write it as a literal or add an entry to sqlcheckAllow/sqlcheckSubst", u.pos, u.key, u.src)
	}
	for k := range sqlcheckAllow {
		if !allowed[k] {
			t.Errorf("sqlcheckAllow entry %q is not needed any more; remove it", k)
		}
	}
	for k := range sqlcheckSubst {
		if !usedSub[k] {
			t.Errorf("sqlcheckSubst entry %q is not used any more; remove it", k)
		}
	}
	t.Logf("%d statement variants resolved", len(stmts))
}

func TestSQLStatementsPrepare(t *testing.T) {
	dsn := os.Getenv("NV_TEST_DB_URL")
	if dsn == "" {
		t.Skip("NV_TEST_DB_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	dbName := fmt.Sprintf("nv_sqlcheck_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(context.Background(), "DROP DATABASE "+dbName+" WITH (FORCE)") }()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = dbName
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate empty database: %v", err)
	}

	stmts, _, _ := collectSQL(t)
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	// Temp tables the code creates at runtime (e.g. for CopyFrom) must exist
	// before statements that read them can be prepared. Everything runs in
	// one transaction that is rolled back.
	if _, err := conn.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), "ROLLBACK") }()
	for _, s := range stmts {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s.sql)), "CREATE TEMP TABLE") {
			if _, err := conn.Exec(ctx, s.sql); err != nil {
				t.Errorf("%s: %v", s.pos, err)
			}
		}
	}
	seen := map[string]bool{}
	n := 0
	for _, s := range stmts {
		if seen[s.sql] {
			continue
		}
		seen[s.sql] = true
		n++
		// Unnamed statement on the protocol level: Parse/Describe only,
		// nothing is executed.
		// A failed Parse aborts the transaction, hence the savepoint.
		if _, err := conn.Exec(ctx, "SAVEPOINT sqlcheck"); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Conn().PgConn().Prepare(ctx, "", s.sql, nil); err != nil {
			t.Errorf("%s: %v\n%s", s.pos, err, strings.TrimSpace(s.sql))
			if _, err := conn.Exec(ctx, "ROLLBACK TO SAVEPOINT sqlcheck"); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("prepared %d distinct statements", n)
}
