package listener

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// find, with the tests people and tools look around with: by name, type, age,
// size, rights and owner. Its first uses on a new host are "what runs as root
// for everybody" (-perm -4000) and "is anything alive here" (-mmin, -mtime);
// a find that lists everything to both is a decoy's.

// findTest says whether the file at name passes.
type findTest func(at string, f *shellFile) bool

// counted reads find's +n, -n and n: more than, less than, exactly.
func counted(text string) (func(v float64) bool, bool) {
	sign := ""
	if text != "" && strings.ContainsRune("+-", rune(text[0])) {
		sign, text = text[:1], text[1:]
	}
	n, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return nil, false
	}
	return func(v float64) bool {
		switch sign {
		case "+":
			return v > n
		case "-":
			return v < n
		}
		return v == n
	}, true
}

func whole(v float64) float64 { return float64(int64(v)) }

func shFind(sh *fakeShell, args []string, stdin string, depth int) (string, string) {
	args = args[1:]
	var roots []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "!" && args[0] != "(" {
		roots, args = append(roots, args[0]), args[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	now := time.Now()
	groups := [][]findTest{nil} // one of them, each all of its tests
	not, least, most := false, 0, 1<<30
	var do string // print, ls, delete or exec
	var run []string
	add := func(t findTest) {
		if not {
			inner := t
			t, not = func(at string, f *shellFile) bool { return !inner(at, f) }, false
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], t)
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		value := func() string {
			if i++; i < len(args) {
				return args[i]
			}
			return ""
		}
		switch a {
		case "!", "-not":
			not = true
		case "-o", "-or":
			groups = append(groups, nil)
		case "(", ")", "-a", "-and", "-xdev", "-mount", "-depth", "-noleaf", "-follow", "-L", "-P", "-H", "-readable", "-prune", "-quit":
		case "-print", "-print0":
			do = "print"
		case "-ls":
			do = "ls"
		case "-delete":
			do = "delete"
		case "-printf":
			value()
			do = "print"
		case "-exec", "-execdir", "-ok":
			do, run = "exec", nil
			for i++; i < len(args) && args[i] != ";" && args[i] != "+"; i++ {
				run = append(run, args[i])
			}
		case "-maxdepth":
			most, _ = strconv.Atoi(value())
		case "-mindepth":
			least, _ = strconv.Atoi(value())
		case "-name", "-iname", "-path", "-wholename", "-ipath":
			want, whole, fold := value(), strings.HasSuffix(a, "path") || a == "-wholename", a[1] == 'i'
			add(func(at string, _ *shellFile) bool {
				pattern, name := want, path.Base(at)
				if whole {
					name = at
				}
				if fold {
					pattern, name = strings.ToLower(pattern), strings.ToLower(name)
				}
				if whole { // Here a star takes a slash too.
					pattern, name = strings.ReplaceAll(pattern, "/", "\x01"), strings.ReplaceAll(name, "/", "\x01")
				}
				ok, _ := path.Match(pattern, name)
				return ok
			})
		case "-type":
			kinds := value()
			add(func(_ string, f *shellFile) bool {
				return strings.Contains(kinds, "d") && f.dir || strings.Contains(kinds, "f") && !f.dir
			})
		case "-mtime", "-atime", "-ctime", "-mmin", "-amin", "-cmin":
			text, unit := value(), 24*time.Hour
			if strings.HasSuffix(a, "min") {
				unit = time.Minute
			}
			test, ok := counted(text)
			if !ok {
				return sh.fail(1, "find: invalid argument `%s' to `%s'\n", text, a)
			}
			broken := strings.Contains(text, ".")
			add(func(_ string, f *shellFile) bool {
				age := float64(now.Sub(f.at)) / float64(unit)
				if !broken {
					age = whole(age)
				}
				return test(age)
			})
		case "-newer", "-anewer", "-cnewer":
			name := value()
			other := sh.fs[sh.abs(name)]
			if other == nil {
				return sh.fail(1, "find: '%s': No such file or directory\n", name)
			}
			add(func(_ string, f *shellFile) bool { return f.at.After(other.at) })
		case "-size":
			text := value()
			unit := 512.0
			if n := len(text); n > 0 {
				if u, ok := map[byte]float64{'c': 1, 'w': 2, 'b': 512, 'k': 1 << 10, 'M': 1 << 20, 'G': 1 << 30}[text[n-1]]; ok {
					unit, text = u, text[:n-1]
				}
			}
			test, ok := counted(text)
			if !ok {
				return sh.fail(1, "find: invalid argument `%s' to `-size'\n", text)
			}
			add(func(_ string, f *shellFile) bool { return test(whole((float64(f.length()) + unit - 1) / unit)) })
		case "-empty":
			add(func(_ string, f *shellFile) bool { return !f.dir && f.length() == 0 })
		case "-perm":
			text := value()
			how := ""
			if text != "" && strings.ContainsRune("-/+", rune(text[0])) {
				how, text = text[:1], text[1:]
			}
			bits, ok := permBits(text)
			if !ok {
				return sh.fail(1, "find: invalid mode '%s'\n", text)
			}
			add(func(_ string, f *shellFile) bool {
				switch how {
				case "-":
					return f.mode&bits == bits
				case "":
					return f.mode == bits
				}
				return f.mode&bits != 0 || bits == 0
			})
		case "-writable":
			add(func(_ string, f *shellFile) bool { return sh.user == "root" || f.owner == sh.user || f.mode&2 != 0 })
		case "-executable":
			add(func(_ string, f *shellFile) bool { return f.dir || f.mode&0o111 != 0 })
		case "-user", "-group", "-uid", "-gid":
			name := value()
			if name == "0" {
				name = "root"
			}
			add(func(_ string, f *shellFile) bool { return f.owner == name })
		case "-nouser", "-nogroup":
			add(func(string, *shellFile) bool { return false })
		default:
			return sh.fail(1, "find: unknown predicate `%s'\n", a)
		}
	}
	var out, wrong strings.Builder
	sh.status = 0
	for _, from := range roots {
		root := sh.abs(from)
		if sh.fs[root] == nil {
			wrong.WriteString("find: '" + from + "': No such file or directory\n")
			sh.status = 1
			continue
		}
		var found []string
		for at, f := range sh.fs {
			rest, ok := strings.CutPrefix(at, strings.TrimSuffix(root, "/"))
			if at == "/" && root == "/" {
				rest, ok = "", true
			}
			if !ok || rest != "" && rest[0] != '/' {
				continue
			}
			if deep := strings.Count(rest, "/"); deep < least || deep > most {
				continue
			}
			if slices.ContainsFunc(groups, func(all []findTest) bool {
				return !slices.ContainsFunc(all, func(t findTest) bool { return !t(at, f) })
			}) {
				shown := strings.TrimSuffix(from, "/") + rest
				if shown == "" {
					shown = "/"
				}
				found = append(found, shown)
			}
		}
		slices.Sort(found)
		switch do {
		case "", "print":
			out.WriteString(joined(found))
		case "delete":
			for _, name := range found {
				if f := sh.fs[sh.abs(name)]; f != nil && !f.dir {
					delete(sh.fs, sh.abs(name))
					sh.changed = true
				}
			}
		default:
			if do == "ls" {
				run = []string{"ls", "-ld", "{}"}
			}
			for _, name := range found {
				one := make([]string, len(run))
				for i, word := range run {
					one[i] = strings.ReplaceAll(word, "{}", name)
				}
				if sh.steps++; len(one) == 0 || sh.steps > shellSteps || out.Len() > shellOutput {
					break
				}
				said, bad, _ := sh.start(one, stdin, depth+1)
				out.WriteString(said)
				wrong.WriteString(bad)
			}
		}
	}
	return out.String(), wrong.String()
}

// permBits reads the rights find is asked for: 4000, or u=s and u+s,g+s.
func permBits(text string) (int, bool) {
	if n, err := strconv.ParseInt(text, 8, 32); err == nil {
		return int(n), true
	}
	bits := 0
	for _, part := range strings.Split(text, ",") {
		at := strings.IndexAny(part, "=+")
		if at < 0 {
			return 0, false
		}
		who := part[:at]
		if who == "" {
			who = "a"
		}
		for _, w := range who {
			shift, special := map[rune]int{'u': 6, 'g': 3, 'o': 0, 'a': 0}[w], map[rune]int{'u': 0o4000, 'g': 0o2000}[w]
			for _, r := range part[at+1:] {
				switch v := map[rune]int{'r': 4, 'w': 2, 'x': 1}[r]; {
				case r == 's':
					bits |= special
				case r == 't':
					bits |= 0o1000
				case v == 0:
					return 0, false
				case w == 'a':
					bits |= v<<6 | v<<3 | v
				default:
					bits |= v << shift
				}
			}
		}
	}
	return bits, true
}
