package listener

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// trailed starts a decoy for protocol with leads in it, which opens to user
// with password.
func trailed(t *testing.T, protocol, user, password string, leads ...wire.Lead) (*Engine, *recorder) {
	t.Helper()
	m := &wire.Manifest{SchemaVersion: 1, Assets: map[string]string{}, Listeners: []wire.Listener{{ID: "decoy", Protocol: protocol, Port: intPtr(0)}}}
	return start(t, m, 1, func(e *Engine) {
		e.SetDetail(true)
		e.SetCapture(2, "research")
		e.SetTrail(&wire.Trail{Salt: "salt", Leads: map[string][]wire.Lead{"decoy": leads}, Doors: map[string][]string{"decoy": {DoorOf("salt", user, password)}}})
	})
}

var three = []wire.Lead{
	{Protocol: "mysql", Host: "10.1.2.3", Port: 3306, User: "app_ro", Password: "Kq7PmZ2wXt9RbL"}, // gitleaks:allow (made up)
	{Protocol: "ssh", Host: "10.1.2.4", Port: 22, User: "deploy", Password: "Tn4VxJ8sHd6QyC"},     // gitleaks:allow (made up)
	{Protocol: "postgres", Port: 5432, User: "etl", Password: "Wb3GfR7kNp5MzA"},                   // gitleaks:allow (made up)
}

func TestTheShellHoldsItsLeads(t *testing.T) {
	sh, _ := shellOf("leads")
	sh.plant(three)
	run := func(line string) string { out, _ := sh.run(line); return out }
	note := run("cat /root/*")
	if !strings.Contains(note, three[0].Password) || !strings.Contains(note, "10.1.2.3") || !strings.Contains(note, "app_ro") {
		t.Errorf("the note: %q", note)
	}
	if got := run("grep -rl sshpass /usr/local/bin /opt 2>/dev/null"); got == "" {
		t.Errorf("no script")
	}
	if got := run("cat /etc/cron.d/*"); !strings.Contains(got, ".sh") {
		t.Errorf("cron: %q", got)
	}
	if got := run("history"); !strings.Contains(got, three[2].Password) || !strings.Contains(got, "127.0.0.1") {
		t.Errorf("history: %q", got)
	}
	plain, _ := shellOf("leads")
	if out, _ := plain.run("cat /root/* /root/.bash_history"); strings.Contains(out, "password") {
		t.Errorf("a shell without leads speaks of a password: %q", out)
	}
}

// Whoever signs in finds the note in their own home, also when the host's admin
// has the same name and a home of files already.
func TestTheNoteLiesInTheHomeOfWhoSignsIn(t *testing.T) {
	for i := range 40 {
		sh, _ := shellOf("home-" + strconv.Itoa(i))
		for _, user := range []string{"deploy", sh.p.Admin} {
			sh, _ := shellOf("home-" + strconv.Itoa(i))
			sh.as(user)
			sh.plant(three)
			out, _ := sh.run("cat notes.txt; cat .bash_history")
			if !strings.Contains(out, three[0].Password) || !strings.Contains(out, three[2].Password) {
				t.Fatalf("%s: %q", user, out)
			}
			if script, _ := sh.run("cat ~/*.sh"); strings.Contains(script, three[0].Password) {
				t.Fatalf("%s: a note in a script: %q", user, script)
			}
		}
	}
}

func TestLeadsLieInTheOtherDecoys(t *testing.T) {
	for protocol, ask := range map[string]string{
		"redis":      "KEYS config:*\r\nGET config:reporting\r\nQUIT\r\n",
		"docker-api": "",
	} {
		e, _ := trailed(t, protocol, "x", "y", three...)
		if protocol == "docker-api" {
			all := dockerContainers(e.who())
			ask = httpRequest("GET", "/containers/"+all[len(all)-1].name+"/json", "", closing)
		}
		if got := exchange(t, e.addr("decoy"), ask); !strings.Contains(got, three[0].Password) || !strings.Contains(got, "10.1.2.3") {
			t.Errorf("%s: %q", protocol, got)
		}
	}
	p := fallbackPersona
	seen := &visitor{leads: three}
	params := map[string]string{"user": "app", "database": p.DBs[0]}
	for _, table := range []string{"settings", "config", "options"} {
		if got := string(pgRun("select * from "+table, params, p, seen).whole()); strings.Contains(got, "reporting_password") && strings.Contains(got, three[0].Password) {
			table = ""
			break
		} else if table == "options" {
			t.Errorf("no table has it: %q", got)
		}
	}
	got := string((&visitor{leads: three}).mongoDoes(p, "find", p.DBs[0], "connections", nil))
	if !strings.Contains(got, three[1].Password) {
		t.Errorf("mongodb: %q", got)
	}
}

func TestWhoIsLetIn(t *testing.T) {
	for password, want := range map[string]bool{"": true, "root": true, "123456": true, "Hunter2!": true, "P@ssw0rd!": true, "Sommer2024": true, "qwerty123": true,
		"xK9$qL2m": false, "Kq7PmZ2wXt9RbL": false, "zxcvbnmlkj": false, "9f86d081884c7d65": false, "correct-horse-battery-staple": false} {
		if got := chosen("admin", password); got != want {
			t.Errorf("%q: %t", password, got)
		}
	}
	e, _ := trailed(t, "telnet", "svc", "Kq7PmZ2wXt9RbL")
	login := func(user, password string) bool {
		return strings.Contains(exchange(t, e.addr("decoy"), user+"\r\n"+password+"\r\nexit\r\n"+"xK9$qL2mPw8\r\nz\r\nxK9$qL2mPw8\r\n"), "logout")
	}
	if login("root", "xK9$qL2mPw7") {
		t.Error("a nonsense password opened it: the first thing a checker tries")
	}
	if !login("root", "admin123") || !login("root", "admin123") {
		t.Error("a password people choose did not")
	}
	if login("root", "letmein") {
		t.Error("the same account has two passwords")
	}
	if !login("svc", "Kq7PmZ2wXt9RbL") {
		t.Error("the planted one did not open it")
	}
	open := 0
	for i := range 6 {
		if login(fmt.Sprintf("user%d", i), "password") {
			open++
		}
	}
	if open > 1 {
		t.Errorf("%d more accounts opened to a guess", open)
	}
}

func TestAPlantedSignInIsToldAtOnce(t *testing.T) {
	e, rec := trailed(t, "telnet", "svc", "Kq7PmZ2wXt9RbL")
	c := dial(t, e.addr("decoy"))
	defer c.Close()
	c.Write([]byte("svc\r\nKq7PmZ2wXt9RbL\r\nid\r\n"))
	ev := rec.next(t) // While the connection is still open.
	if cred := ev.Detail.Credential; cred == nil || cred.Username != "svc" || ev.Detail.Session != nil {
		t.Fatalf("%+v", ev.Detail)
	}
}

func TestSSHLetsAPlantedPasswordIn(t *testing.T) {
	for _, tool := range []string{"ssh", "sshpass"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no ", tool)
		}
	}
	sshFailWait = [2]time.Duration{}
	e, rec := trailed(t, "ssh", "deploy", three[1].Password, three[0])
	_, port, _ := net.SplitHostPort(e.addr("decoy"))
	run := func(password, stdin string, more ...string) string {
		args := append([]string{"-p", password, "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
			"-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=5", "-p", port}, more...)
		cmd := exec.Command("sshpass", args...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out) + " [" + err.Error() + "]"
		}
		return string(out)
	}
	if got := run("letmein", "", "root@127.0.0.1", "id"); !strings.Contains(got, "Permission denied") {
		t.Fatalf("a guess: %q", got)
	}
	if got := run(three[1].Password, "", "deploy@127.0.0.1", "id; whoami; pwd; cat notes.txt"); !strings.HasPrefix(got, "uid=100") || !strings.Contains(got, "(deploy) gid=100") ||
		!strings.Contains(got, "\ndeploy\n/home/deploy\n") || !strings.Contains(got, three[0].Password) || strings.Contains(got, "\r") {
		t.Fatalf("a command: %q", got)
	}
	if got := run(three[1].Password, "", "deploy@127.0.0.1", "cat /etc/shadow /root/.bash_history; ls /root; sudo id; echo x > /etc/passwd"); strings.Count(got, "ermission denied") != 4 || !strings.Contains(got, "not in the sudoers file") {
		t.Errorf("more than the user may: %q", got)
	}
	if got := run(three[1].Password, "", "deploy@127.0.0.1", "false"); !strings.Contains(got, "exit status 1") {
		t.Errorf("how it ended: %q", got)
	}
	if got := run(three[1].Password, "echo one > /tmp/f\ncat /tmp/f\nexit\n", "-tt", "deploy@127.0.0.1"); !strings.Contains(got, "\r\none\r\n") || !strings.Contains(got, ":~$ ") || !strings.Contains(got, "logout") {
		t.Errorf("a terminal: %q", got)
	}
	if got := run(three[1].Password, "", "-W", "10.0.0.1:80", "deploy@127.0.0.1"); !strings.Contains(got, "forwarding failed") {
		t.Errorf("a way through: %q", got)
	}
	// What the manager hears: each sign-in at once, and each session at its end.
	signIns, sessions, forwards := 0, 0, 0
	for range 11 {
		d := rec.next(t).Detail
		if d.Credential != nil && d.Session == nil {
			signIns++
		}
		if d.Session != nil {
			sessions++
			if strings.Contains(strings.Join(d.Session.Commands, "\n"), "forward 10.0.0.1:80") {
				forwards++
			}
		}
	}
	if signIns != 6 || sessions != 5 || forwards != 1 {
		t.Errorf("%d sign-ins, %d sessions, %d ways through", signIns, sessions, forwards)
	}
}

func TestATrailIsCutToItsBounds(t *testing.T) {
	bad := &wire.Trail{Leads: map[string][]wire.Lead{"a": {{Protocol: "ssh", Host: "x;rm -rf /", Port: 22, User: "u", Password: "p"}, {Protocol: "ssh", Port: 22, User: "u", Password: "p'"},
		{Protocol: "ssh", Port: 0, User: "u", Password: "p"}}, "b": {three[0], three[1], three[2], three[0]}}, Doors: map[string][]string{"a": make([]string, 5000)}}
	got := bad.Within()
	if len(got.Leads["a"]) != 0 || len(got.Leads["b"]) != wire.TrailLeads || len(got.Doors["a"]) != wire.TrailDoors {
		t.Fatalf("%d %d %d", len(got.Leads["a"]), len(got.Leads["b"]), len(got.Doors["a"]))
	}
}
