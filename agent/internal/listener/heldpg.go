package listener

import (
	"encoding/binary"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What the PostgreSQL decoy answers a statement with.

// pgResult is a statement's answer: its columns (or that it has none), and its
// rows with the tag that ends them.
type pgResult struct {
	sql           string
	done, failed  bool
	columns, rows []byte
}

// once answers the portal's statement the first time it is asked for, so that
// a describe and an execute insert one row and not two.
func (r *pgResult) once(answer func(string) pgResult) *pgResult {
	if r == nil {
		return &pgResult{}
	}
	if !r.done {
		sql := r.sql
		*r = answer(sql)
		r.sql, r.done = sql, true
	}
	return r
}

// whole is the answer to a simple query.
func (r pgResult) whole() []byte {
	var out []byte
	if !r.failed && r.columns[0] != 'n' { // Only the extended protocol says that there are none.
		out = append(out, r.columns...)
	}
	return append(append(out, r.rows...), pgMessage('Z', []byte("I"))...)
}

func pgTag(tag string) []byte { return pgMessage('C', []byte(tag+"\x00")) }

func pgTable(columns []string, rows [][]string) pgResult {
	head := binary.BigEndian.AppendUint16(nil, uint16(len(columns)))
	for _, c := range columns {
		head = append(head, c+"\x00"...)
		head = append(head, 0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0) // text
	}
	r := pgResult{columns: pgMessage('T', head)}
	for _, row := range rows {
		body := binary.BigEndian.AppendUint16(nil, uint16(len(row)))
		for _, v := range row {
			if v == sqlNull {
				body = append(body, 0xff, 0xff, 0xff, 0xff)
				continue
			}
			body = append(binary.BigEndian.AppendUint32(body, uint32(len(v))), v...)
		}
		r.rows = append(r.rows, pgMessage('D', body)...)
	}
	r.rows = append(r.rows, pgTag("SELECT "+strconv.Itoa(len(rows)))...)
	return r
}

func pgDone(tag string) pgResult { return pgResult{columns: pgMessage('n', nil), rows: pgTag(tag)} }

func pgFails(code, message string) pgResult {
	return pgResult{failed: true, columns: pgError("ERROR", code, message), rows: pgError("ERROR", code, message)}
}

var (
	pgProgram  = regexp.MustCompile(`(?is)^copy\s+([^\s(]+)\s*(?:\([^)]*\))?\s+from\s+program\s+(?:E)?('(?:[^']|'')*')`)
	pgToProg   = regexp.MustCompile(`(?is)^copy\s+.*\s+to\s+program\s`)
	pgReadFile = regexp.MustCompile(`(?is)pg_(?:read_file|read_binary_file)\s*\(\s*('(?:[^']|'')*')`)
	pgListDir  = regexp.MustCompile(`(?is)pg_ls_dir\s*\(\s*('(?:[^']|'')*')`)
)

// pgRun answers one statement of the visitor's.
func pgRun(sql string, params map[string]string, p *Persona, seen *visitor) pgResult {
	low := strings.ToLower(sql)
	user := firstOf(params["user"], "postgres")
	db := firstOf(params["database"], user)
	for _, one := range []struct{ has, column, value string }{
		{"version()", "version", p.PostgresLong}, {"session_user", "session_user", user}, {"current_user", "current_user", user},
		{"current_database", "current_database", db}, {"show server_version", "server_version", p.pgVersion()},
	} {
		if strings.Contains(low, one.has) {
			return pgTable([]string{one.column}, [][]string{{one.value}})
		}
	}
	seen.mu.Lock()
	defer seen.mu.Unlock()
	store := seen.sqlStore(p)
	var unheard session // The statement is on record already.
	shell := newShell(p.Linux, &unheard, p)
	shell.user, shell.cwd = "postgres", "/var/lib/postgresql"
	if m := pgProgram.FindStringSubmatch(sql); m != nil {
		t := store.table(sqlName(m[1]))
		if t == nil {
			return pgFails("42P01", `relation "`+sqlName(m[1])+`" does not exist`)
		}
		command, _ := sqlLiteral(m[2])
		out, _ := shell.run(command)
		lines := linesOf(strings.ReplaceAll(out, "\r\n", "\n"))
		for _, l := range lines {
			row := make([]string, len(t.columns))
			for i := range row {
				row[i] = sqlNull
			}
			row[0] = l
			store.add(t, row)
		}
		return pgDone("COPY " + strconv.Itoa(len(lines)))
	}
	if pgToProg.MatchString(sql) {
		return pgDone("COPY 1")
	}
	if m := pgReadFile.FindStringSubmatch(sql); m != nil {
		name, _ := sqlLiteral(m[1])
		f := shell.fs[shell.abs(name)]
		switch {
		case f == nil:
			return pgFails("58P01", `could not open file "`+printable([]byte(name), 120)+`" for reading: No such file or directory`)
		case f.dir || f.owner != "postgres" && f.mode&4 == 0:
			return pgFails("42501", `could not open file "`+printable([]byte(name), 120)+`" for reading: Permission denied`)
		}
		return pgTable([]string{"pg_read_file"}, [][]string{{f.data}})
	}
	if m := pgListDir.FindStringSubmatch(sql); m != nil {
		name, _ := sqlLiteral(m[1])
		at := shell.abs(name)
		if f := shell.fs[at]; f == nil || !f.dir {
			return pgFails("58P01", `could not open directory "`+printable([]byte(name), 120)+`": No such file or directory`)
		}
		var rows [][]string
		for file := range shell.fs {
			if rest, ok := strings.CutPrefix(file, strings.TrimSuffix(at, "/")+"/"); ok && rest != "" && !strings.Contains(rest, "/") {
				rows = append(rows, []string{rest})
			}
		}
		slices.SortFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
		return pgTable([]string{"pg_ls_dir"}, rows)
	}
	if strings.Contains(low, "pg_database") && strings.Contains(low, "datname") {
		rows := [][]string{{"postgres"}, {"template1"}, {"template0"}}
		for _, name := range p.DBs {
			rows = append(rows, []string{name})
		}
		return pgTable([]string{"datname"}, rows)
	}
	if strings.Contains(low, "information_schema.tables") || strings.Contains(low, "pg_tables") || strings.Contains(low, "pg_stat_user_tables") {
		var rows [][]string
		for _, name := range store.names() {
			rows = append(rows, []string{"public", name})
		}
		if !strings.Contains(low, "schema") || !strings.Contains(low[:max(strings.Index(low, " from "), 0)], "schema") {
			for i := range rows {
				rows[i] = rows[i][1:]
			}
			return pgTable([]string{map[bool]string{true: "table_name", false: "tablename"}[strings.Contains(low, "table_name")]}, rows)
		}
		return pgTable([]string{"table_schema", "table_name"}, rows)
	}
	if a, ok := store.run(sql); ok {
		switch {
		case a.missing != "":
			return pgFails("42P01", `relation "`+a.missing+`" does not exist`)
		case a.exists != "":
			return pgFails("42P07", `relation "`+a.exists+`" already exists`)
		case a.column != "":
			return pgFails("42703", `column "`+a.column+`" does not exist`)
		case a.verb == "SELECT":
			return pgTable(a.columns, a.rows)
		case a.verb == "INSERT":
			return pgDone("INSERT 0 " + strconv.Itoa(a.n))
		case a.verb == "DELETE" || a.verb == "UPDATE":
			return pgDone(a.verb + " " + strconv.Itoa(a.n))
		}
		return pgDone(a.verb)
	}
	tag := "SELECT 0"
	if f := strings.Fields(low); len(f) > 0 {
		switch f[0] {
		case "create", "drop", "alter":
			if len(f) > 1 {
				if f[1] == "or" && len(f) > 3 { // CREATE OR REPLACE FUNCTION
					f[1] = f[3]
				}
				tag = strings.ToUpper(f[0] + " " + f[1])
			}
		case "copy":
			tag = "COPY 0"
		case "update", "delete":
			tag = strings.ToUpper(f[0]) + " 0"
		case "set", "begin", "commit", "rollback", "grant", "revoke", "vacuum", "analyze", "reset", "discard":
			tag = strings.ToUpper(f[0])
		}
	}
	return pgDone(tag)
}

// pgDescribed is what a prepared statement takes and gives. Only one that
// reads is run for it.
func pgDescribed(sql string, answer func(string) pgResult) []byte {
	n := 0
	for strings.Contains(sql, "$"+strconv.Itoa(n+1)) && n < 100 {
		n++
	}
	takes := binary.BigEndian.AppendUint16(nil, uint16(n))
	for range n {
		takes = binary.BigEndian.AppendUint32(takes, 25) // text
	}
	out := pgMessage('t', takes)
	if low := strings.ToLower(strings.TrimSpace(sql)); !strings.HasPrefix(low, "select") && !strings.HasPrefix(low, "show") {
		return append(out, pgMessage('n', nil)...)
	}
	r := answer(sql)
	if r.failed {
		return r.columns
	}
	return append(out, r.columns...)
}

// pgGiven puts the values of a Bind into its statement: how each is written,
// how many there are, and each with its length. Only text is read.
func pgGiven(sql string, b []byte) string {
	number := func() (int, bool) {
		if len(b) < 2 {
			return 0, false
		}
		n := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		return n, true
	}
	formats, ok := number()
	if !ok || len(b) < 2*formats {
		return sql
	}
	b = b[2*formats:]
	n, ok := number()
	if !ok || n > 100 {
		return sql
	}
	var values []string
	for range n {
		if len(b) < 4 {
			return sql
		}
		size := int(int32(binary.BigEndian.Uint32(b)))
		b = b[4:]
		if size < 0 {
			values = append(values, "NULL")
			continue
		}
		if size > len(b) {
			return sql
		}
		values = append(values, "'"+strings.ReplaceAll(string(b[:size]), "'", "''")+"'")
		b = b[size:]
	}
	for i := len(values); i > 0; i-- { // $10 before $1
		sql = strings.ReplaceAll(sql, "$"+strconv.Itoa(i), values[i-1])
	}
	return clip(sql, 16<<10)
}
