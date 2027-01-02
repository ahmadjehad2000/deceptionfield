package listener

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The tables behind the MySQL and the PostgreSQL decoy: a few that look like
// an application's, with people who do not exist, and what the visitor made
// of them. It is no SQL engine. It understands the plain statements somebody
// looks around with, or proves a break-in with (a table made, filled, read
// and dropped); what it does not understand it leaves to its caller.

const sqlNull = "\x00NULL"

type sqlTable struct {
	name    string
	columns []string
	rows    [][]string
}

type sqlHeld struct {
	tables []*sqlTable
	size   int
}

// sqlAnswer is what a statement gives: rows under columns, or how many rows it
// changed, or what is wrong with it.
type sqlAnswer struct {
	columns []string
	rows    [][]string
	verb    string // SELECT, INSERT, CREATE TABLE and so on
	n       int
	missing string // the table there is none of
	exists  string // the table there is already
	column  string // the column there is none of
}

func (v *visitor) sqlStore(p *Persona) *sqlHeld {
	if v.sql == nil {
		v.sql = &sqlHeld{tables: sqlTables(p)}
		for _, l := range v.leads {
			for _, t := range v.sql.tables {
				if slices.Equal(t.columns, []string{"name", "value"}) {
					for _, row := range leadRows(l, "127.0.0.1") {
						t.rows = append(t.rows, []string{row[0], row[1]})
					}
				}
			}
		}
	}
	return v.sql
}

// sqlTables are the persona's own.
func sqlTables(p *Persona) []*sqlTable {
	d := p.stream("sql")
	day := func(back int) string {
		return p.Pulled.AddDate(0, 0, -d.n(back)).Add(time.Duration(d.n(86400)) * time.Second).Format("2006-01-02 15:04:05")
	}
	people := &sqlTable{name: d.pick([]string{"users", "accounts", "members"}), columns: []string{"id", "name", "email", "role", "password_hash", "created_at"}}
	for i := range 12 + d.n(30) {
		first, last, mail := p.person(fmt.Sprint("sql/", i))
		role := "user"
		if i == 0 {
			role = "admin"
		}
		people.rows = append(people.rows, []string{strconv.Itoa(i + 1), first + " " + last, mail, role, "$2y$10$" + d.id(53), day(700)})
	}
	customers := &sqlTable{name: d.pick([]string{"customers", "clients", "contacts"}), columns: []string{"id", "company", "contact", "email", "city"}}
	for i := range 15 + d.n(40) {
		first, last, _ := p.person(fmt.Sprint("sql-customer/", i))
		company := last + " " + d.pick([]string{"GmbH", "Ltd", "AG", "Logistics", "Foods", "Partners", "Trading", "Services", "& Sons"})
		customers.rows = append(customers.rows, []string{strconv.Itoa(100 + i), company, first + " " + last,
			strings.ToLower(first) + "@" + strings.ToLower(last) + ".example", d.pick([]string{"Lyon", "Bergen", "Porto", "Graz", "Aarhus", "Ghent", "Brno", "Cork", "Turku", "Malaga"})})
	}
	settings := &sqlTable{name: d.pick([]string{"settings", "config", "options"}), columns: []string{"name", "value"}, rows: [][]string{
		{"site_name", p.Domain}, {"schema_version", strconv.Itoa(40 + d.n(300))}, {"maintenance", "0"}, {"mail_from", "noreply@" + strings.ToLower(p.Domain) + ".local"},
		{"backup_host", p.lan(10 + d.n(60))}, {"last_cron", p.LastLogin.Format("2006-01-02 15:04:05")}}}
	sales := &sqlTable{name: d.pick([]string{"orders", "invoices", "payments"}), columns: []string{"id", "customer_id", "total", "status", "created_at"}}
	for i := range 20 + d.n(60) {
		sales.rows = append(sales.rows, []string{strconv.Itoa(20000 + d.n(40) + i*41), strconv.Itoa(100 + d.n(len(customers.rows))),
			fmt.Sprintf("%d.%02d", 20+d.n(4000), d.n(100)), d.pick([]string{"paid", "paid", "open", "shipped", "cancelled"}), day(400)})
	}
	out := []*sqlTable{people, customers, settings, sales}
	slices.SortFunc(out, func(a, b *sqlTable) int { return strings.Compare(a.name, b.name) })
	return out
}

func (s *sqlHeld) table(name string) *sqlTable {
	for _, t := range s.tables {
		if t.name == name {
			return t
		}
	}
	return nil
}

func (s *sqlHeld) names() []string {
	var out []string
	for _, t := range s.tables {
		out = append(out, t.name)
	}
	slices.Sort(out)
	return out
}

// add gives a table one row, as long as the visitor has room.
func (s *sqlHeld) add(t *sqlTable, row []string) bool {
	n := 0
	for i := range row {
		row[i] = clip(row[i], 250)
		n += len(row[i])
	}
	if s.size+n > visitorText || len(t.rows) >= 2000 {
		return false
	}
	s.size += n
	t.rows = append(t.rows, row)
	return true
}

var (
	sqlCreate = regexp.MustCompile(`(?is)^create\s+(?:temp(?:orary)?\s+|unlogged\s+)?table\s+(if\s+not\s+exists\s+)?([^\s(]+)\s*\((.*)\)[^)]*$`)
	sqlDrop   = regexp.MustCompile(`(?is)^drop\s+table\s+(if\s+exists\s+)?([^\s;]+)`)
	sqlInsert = regexp.MustCompile(`(?is)^insert\s+(?:ignore\s+)?into\s+([^\s(]+)\s*(?:\(([^)]*)\))?\s*values\s*(.*)$`)
	sqlDelete = regexp.MustCompile(`(?is)^(?:delete\s+from|truncate(?:\s+table)?)\s+([^\s;]+)\s*(?:where\s+(.*))?$`)
	sqlUpdate = regexp.MustCompile(`(?is)^update\s+([^\s]+)\s+set\s+(.*?)(?:\s+where\s+(.*))?$`)
	sqlSelect = regexp.MustCompile(`(?is)^select\s+(.*?)\s+from\s+([^\s;]+)(?:\s+where\s+(.*?))?(?:\s+order\s+by\s+(.*?))?(?:\s+limit\s+(\d+)(?:\s*,\s*(\d+))?)?(?:\s+offset\s+(\d+))?$`)
	sqlValue  = regexp.MustCompile(`(?is)^select\s+(.+)$`)
	sqlIs     = regexp.MustCompile(`(?is)^\s*([\w."` + "`" + `]+)\s*(=|<>|!=|like|ilike|>|<)\s*('(?:[^']|'')*'|-?[\d.]+)\s*$`)
	sqlAlias  = regexp.MustCompile(`(?is)^(.*?)\s+(?:as\s+)?["` + "`" + `]?([\w ]+?)["` + "`" + `]?$`)
	sqlSum    = regexp.MustCompile(`^(-?\d{1,9})\s*([-+*])\s*(-?\d{1,9})$`)
)

// sqlName is a table's or a column's name without its schema and its quotes.
func sqlName(name string) string {
	name = strings.ToLower(strings.NewReplacer(`"`, "", "`", "", ";", "").Replace(strings.TrimSpace(name)))
	return clip(name[strings.LastIndex(name, ".")+1:], 64)
}

// sqlParts splits a list at the commas that are in no quotes or brackets.
func sqlParts(text string) []string {
	var out []string
	from, deep, quoted := 0, 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			deep++
		case c == ')':
			deep--
		case c == ',' && deep == 0:
			out, from = append(out, strings.TrimSpace(text[from:i])), i+1
		}
	}
	return append(out, strings.TrimSpace(text[from:]))
}

// sqlLiteral is the value of a quoted text or a number, or of two numbers put
// together.
func sqlLiteral(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if i := strings.Index(text, "::"); i > 0 {
		text = text[:i]
	}
	if n := len(text); n >= 2 && text[0] == '\'' && text[n-1] == '\'' {
		return strings.ReplaceAll(text[1:n-1], "''", "'"), true
	}
	if strings.EqualFold(text, "null") {
		return sqlNull, true
	}
	if _, err := strconv.ParseFloat(text, 64); err == nil {
		return text, true
	}
	if m := sqlSum.FindStringSubmatch(text); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[3])
		switch m[2] {
		case "+":
			return strconv.Itoa(a + b), true
		case "-":
			return strconv.Itoa(a - b), true
		}
		return strconv.Itoa(a * b), true
	}
	return "", false
}

// sqlFits says which rows a WHERE lets through: comparisons joined by AND. One
// it cannot read lets none through.
func sqlFits(t *sqlTable, where string) func(row []string) bool {
	if strings.TrimSpace(where) == "" {
		return func([]string) bool { return true }
	}
	type test struct {
		at      int
		op, val string
	}
	var tests []test
	for _, part := range regexp.MustCompile(`(?i)\s+and\s+`).Split(where, 16) {
		if v, ok := sqlLiteral(strings.ReplaceAll(part, "=", "-")); ok && strings.Contains(part, "=") && v == "0" {
			continue // 1=1
		}
		m := sqlIs.FindStringSubmatch(part)
		if m == nil {
			return func([]string) bool { return false }
		}
		at := slices.Index(t.columns, sqlName(m[1]))
		v, _ := sqlLiteral(m[3])
		if at < 0 {
			return func([]string) bool { return false }
		}
		tests = append(tests, test{at, strings.ToLower(m[2]), v})
	}
	return func(row []string) bool {
		for _, c := range tests {
			have := row[c.at]
			ok := false
			switch c.op {
			case "=":
				ok = have == c.val
			case "<>", "!=":
				ok = have != c.val
			case "like", "ilike":
				ok = sqlLike(strings.ToLower(c.val), strings.ToLower(have))
			default:
				a, _ := strconv.ParseFloat(have, 64)
				b, _ := strconv.ParseFloat(c.val, 64)
				ok = c.op == ">" && a > b || c.op == "<" && a < b
			}
			if !ok {
				return false
			}
		}
		return true
	}
}

func sqlLike(pattern, text string) bool {
	parts := strings.Split(pattern, "%")
	if len(parts) == 1 {
		return pattern == text
	}
	if !strings.HasPrefix(text, parts[0]) {
		return false
	}
	text = text[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(text, p)
		if i < 0 {
			return false
		}
		text = text[i+len(p):]
	}
	return strings.HasSuffix(text, parts[len(parts)-1])
}

// run answers one statement; false when it is none of those it knows.
func (s *sqlHeld) run(query string) (sqlAnswer, bool) {
	query = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(query), "; \t\r\n"))
	if m := sqlCreate.FindStringSubmatch(query); m != nil {
		name := sqlName(m[2])
		if s.table(name) != nil {
			if m[1] != "" {
				return sqlAnswer{verb: "CREATE TABLE"}, true
			}
			return sqlAnswer{exists: name}, true
		}
		t := &sqlTable{name: name}
		for _, c := range sqlParts(m[3]) {
			if f := strings.Fields(c); len(f) > 0 && !slices.Contains([]string{"primary", "constraint", "unique", "key", "index", "foreign", "check"}, strings.ToLower(f[0])) {
				t.columns = append(t.columns, sqlName(f[0]))
			}
		}
		if len(t.columns) > 0 && len(t.columns) <= 64 && len(s.tables) < visitorRows {
			s.tables = append(s.tables, t)
		}
		return sqlAnswer{verb: "CREATE TABLE"}, true
	}
	if m := sqlDrop.FindStringSubmatch(query); m != nil {
		name := sqlName(m[2])
		if s.table(name) == nil && m[1] == "" {
			return sqlAnswer{missing: name}, true
		}
		s.tables = slices.DeleteFunc(s.tables, func(t *sqlTable) bool { return t.name == name })
		return sqlAnswer{verb: "DROP TABLE"}, true
	}
	if m := sqlInsert.FindStringSubmatch(query); m != nil {
		t := s.table(sqlName(m[1]))
		if t == nil {
			return sqlAnswer{missing: sqlName(m[1])}, true
		}
		into := t.columns
		if m[2] != "" {
			into = nil
			for _, c := range sqlParts(m[2]) {
				into = append(into, sqlName(c))
			}
		}
		n := 0
		for _, tuple := range sqlParts(m[3]) {
			if len(tuple) < 2 || tuple[0] != '(' || tuple[len(tuple)-1] != ')' {
				break
			}
			row := make([]string, len(t.columns))
			for i := range row {
				row[i] = sqlNull
			}
			for i, value := range sqlParts(tuple[1 : len(tuple)-1]) {
				if i < len(into) {
					if at := slices.Index(t.columns, into[i]); at >= 0 {
						if v, ok := sqlLiteral(value); ok {
							row[at] = v
						} else {
							row[at] = time.Now().UTC().Format("2006-01-02 15:04:05") // now() and its like
						}
					} else {
						return sqlAnswer{column: into[i]}, true
					}
				}
			}
			s.add(t, row)
			n++
		}
		return sqlAnswer{verb: "INSERT", n: n}, n > 0
	}
	if m := sqlDelete.FindStringSubmatch(query); m != nil {
		t := s.table(sqlName(m[1]))
		if t == nil {
			return sqlAnswer{missing: sqlName(m[1])}, true
		}
		before := len(t.rows)
		t.rows = slices.DeleteFunc(t.rows, sqlFits(t, m[2]))
		if strings.EqualFold(query[:8], "truncate") {
			return sqlAnswer{verb: "TRUNCATE TABLE"}, true
		}
		return sqlAnswer{verb: "DELETE", n: before - len(t.rows)}, true
	}
	if m := sqlUpdate.FindStringSubmatch(query); m != nil {
		t := s.table(sqlName(m[1]))
		if t == nil {
			return sqlAnswer{missing: sqlName(m[1])}, true
		}
		fits, n := sqlFits(t, m[3]), 0
		for i, row := range t.rows {
			if !fits(row) {
				continue
			}
			n++
			row = slices.Clone(row)
			for _, set := range sqlParts(m[2]) {
				name, value, _ := strings.Cut(set, "=")
				at := slices.Index(t.columns, sqlName(name))
				if at < 0 {
					return sqlAnswer{column: sqlName(name)}, true
				}
				if v, ok := sqlLiteral(value); ok && s.size+len(v) <= visitorText {
					row[at] = clip(v, 250)
					s.size += len(row[at])
				}
			}
			t.rows[i] = row
		}
		return sqlAnswer{verb: "UPDATE", n: n}, true
	}
	if m := sqlSelect.FindStringSubmatch(query); m != nil {
		return s.choose(m)
	}
	if m := sqlValue.FindStringSubmatch(query); m != nil && !regexp.MustCompile(`(?i)\sfrom\s`).MatchString(query) {
		a := sqlAnswer{verb: "SELECT"}
		var row []string
		for _, part := range sqlParts(m[1]) {
			name := "?column?"
			v, ok := sqlLiteral(part)
			if !ok {
				if as := sqlAlias.FindStringSubmatch(part); as != nil {
					v, ok = sqlLiteral(as[1])
					name = as[2]
				}
			}
			if !ok {
				return sqlAnswer{}, false
			}
			a.columns, row = append(a.columns, name), append(row, v)
		}
		a.rows = [][]string{row}
		return a, true
	}
	return sqlAnswer{}, false
}

// choose is SELECT ... FROM one table.
func (s *sqlHeld) choose(m []string) (sqlAnswer, bool) {
	t := s.table(sqlName(m[2]))
	if t == nil {
		if strings.ContainsAny(m[2], "(,") || strings.Contains(strings.ToLower(m[2]), "pg_") || strings.Contains(strings.ToLower(m[2]), "information_schema") ||
			strings.HasPrefix(strings.ToLower(m[2]), "mysql.") {
			return sqlAnswer{}, false
		}
		return sqlAnswer{missing: sqlName(m[2])}, true
	}
	fits := sqlFits(t, m[3])
	var rows [][]string
	for _, row := range t.rows {
		if fits(row) {
			rows = append(rows, row)
		}
	}
	a := sqlAnswer{verb: "SELECT"}
	if what := strings.ToLower(strings.ReplaceAll(m[1], " ", "")); strings.HasPrefix(what, "count(") {
		a.columns, a.rows = []string{"count"}, [][]string{{strconv.Itoa(len(rows))}}
		return a, true
	}
	if by := strings.Fields(m[4]); len(by) > 0 {
		if at := slices.Index(t.columns, sqlName(strings.TrimRight(by[0], ","))); at >= 0 {
			down := len(by) > 1 && strings.EqualFold(by[1], "desc")
			slices.SortStableFunc(rows, func(x, y []string) int {
				a, err1 := strconv.ParseFloat(x[at], 64)
				b, err2 := strconv.ParseFloat(y[at], 64)
				c := strings.Compare(x[at], y[at])
				if err1 == nil && err2 == nil {
					c = int(max(-1, min(1, a-b)))
					if a != b && c == 0 {
						c = map[bool]int{true: 1, false: -1}[a > b]
					}
				}
				if down {
					return -c
				}
				return c
			})
		}
	}
	skip, _ := strconv.Atoi(m[7])
	most, err := strconv.Atoi(m[5])
	if err != nil {
		most = len(rows)
	}
	if m[6] != "" { // LIMIT skip, most
		skip = most
		most, _ = strconv.Atoi(m[6])
	}
	rows = rows[min(skip, len(rows)):]
	rows = rows[:min(most, len(rows), 1000)]
	var at []int
	for _, c := range sqlParts(m[1]) {
		if c == "*" || strings.HasSuffix(c, ".*") {
			for i, name := range t.columns {
				at, a.columns = append(at, i), append(a.columns, name)
			}
			continue
		}
		name := sqlName(c)
		i := slices.Index(t.columns, name)
		if as := sqlAlias.FindStringSubmatch(c); i < 0 && as != nil {
			i, name = slices.Index(t.columns, sqlName(as[1])), as[2]
		}
		if i < 0 {
			return sqlAnswer{column: sqlName(c)}, true
		}
		at, a.columns = append(at, i), append(a.columns, name)
	}
	for _, row := range rows {
		one := make([]string, len(at))
		for i, k := range at {
			one[i] = row[k]
		}
		a.rows = append(a.rows, one)
	}
	return a, true
}
