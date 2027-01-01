// Command deceptionfield-agent is the Deception Field network-mode agent.
//
//	deceptionfield-agent enroll --manager URL --token TOKEN [--dir DIR] [--bind ADDR] [--force]
//	deceptionfield-agent run [--dir DIR]
//	deceptionfield-agent service install [--dir DIR] | uninstall | start | stop
//	deceptionfield-agent version
//
// The token may come from DF_ENROLL_TOKEN instead of --token. run is a console
// process that stops on SIGINT or SIGTERM (Ctrl+C on Windows). On Windows,
// service installs the agent as the DeceptionfieldAgent service, whose SCM
// entry point is the hidden "service run [--dir DIR]"; it logs to agent.log in
// the state directory. On Linux it writes a systemd service limited to what the
// decoys need (package linuxsvc). macOS keeps launchd.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/deceptionfield/deceptionfield/agent/internal/agent"
	"github.com/deceptionfield/deceptionfield/agent/internal/apart"
	"github.com/deceptionfield/deceptionfield/agent/internal/crumbs"
	"github.com/deceptionfield/deceptionfield/agent/internal/filedecoy"
	"github.com/deceptionfield/deceptionfield/agent/internal/hitlog"
	"github.com/deceptionfield/deceptionfield/agent/internal/limits"
	"github.com/deceptionfield/deceptionfield/agent/internal/linuxsvc"
	"github.com/deceptionfield/deceptionfield/agent/internal/listener"
	"github.com/deceptionfield/deceptionfield/agent/internal/pcap"
	"github.com/deceptionfield/deceptionfield/agent/internal/spool"
	"github.com/deceptionfield/deceptionfield/agent/internal/state"
	"github.com/deceptionfield/deceptionfield/agent/internal/update"
	"github.com/deceptionfield/deceptionfield/agent/internal/winsvc"
	"github.com/deceptionfield/deceptionfield/agent/internal/wire"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  deceptionfield-agent enroll --manager URL --token TOKEN [--dir DIR] [--bind ADDR] [--ca-file PEM [--ca-only]] [--force]
  deceptionfield-agent run [--dir DIR] [--log]
  deceptionfield-agent service install [--dir DIR] [--profiles] [--unconfined] | uninstall | start | stop
                                               (--profiles and --unconfined: Linux)
  deceptionfield-agent decoys [--bind ADDR]   (protocol decoys for the Docker sensor; plans on stdin)
  deceptionfield-agent capture check          (whether packet capture can run here, as JSON)
  deceptionfield-agent version`

// errUsage makes main print the usage and exit 2.
var errUsage = errors.New("usage")

func main() {
	agent.Version = version
	// Taken before anything can rename this binary (an automatic update), so a
	// restart runs whatever is then at this path.
	agent.StartPath()
	setName()
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
		return
	case "enroll":
		err = enroll(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case apart.Command: // The decoys' process, started by run alone.
		err = apart.Work(version)
	case "guard":
		err = guard(os.Args[2:])
	case "service":
		err = service(os.Args[2:])
	case "decoys":
		err = decoys(os.Args[2:])
	case "capture":
		err = captureCheck(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if errors.Is(err, errUsage) {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		os.Exit(1)
	}
}

func defaultDir() string {
	return stateDir(name, func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	})
}

func flags(command string) *flag.FlagSet {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func enroll(args []string) error {
	fs := flags("enroll")
	manager := fs.String("manager", "", "manager base URL")
	token := fs.String("token", "", "one-time enrolment token (or set DF_ENROLL_TOKEN)")
	dir := fs.String("dir", defaultDir(), "state directory")
	bind := fs.String("bind", "0.0.0.0", "IP address the listeners bind (0.0.0.0 or :: for all)")
	force := fs.Bool("force", false, "replace an existing enrolment")
	caFile := fs.String("ca-file", os.Getenv("DF_AGENT_CA_FILE"), "PEM file of a private certificate authority to trust for the manager (or set DF_AGENT_CA_FILE)")
	caOnly := fs.Bool("ca-only", os.Getenv("DF_AGENT_CA_ONLY") == "1", "trust no other authority for the manager (or set DF_AGENT_CA_ONLY=1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("enroll: unexpected argument %q", fs.Arg(0))
	}
	if u, err := url.Parse(*manager); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("enroll: --manager must be an http or https URL")
	}
	if net.ParseIP(*bind) == nil {
		return fmt.Errorf("enroll: --bind must be an IP address such as 0.0.0.0, :: or 192.0.2.10, not %q", *bind)
	}
	if *token == "" {
		*token = os.Getenv("DF_ENROLL_TOKEN")
	}
	if *token == "" {
		return errors.New("enroll: --token or DF_ENROLL_TOKEN is required")
	}
	var ca []byte
	if *caOnly && *caFile == "" {
		return errors.New("enroll: --ca-only needs --ca-file")
	}
	if *caFile != "" {
		var err error
		if ca, err = wire.ReadCA(*caFile); err != nil {
			return fmt.Errorf("enroll: %w", err)
		}
	}
	hostname, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("enroll: hostname: %w", err)
	}
	return agent.Enroll(context.Background(), wire.NewEnrollClient(*manager, ca, *caOnly), agent.Enrolment{
		Dir: *dir, Manager: *manager, Bind: *bind, Token: *token, Hostname: hostname, Force: *force, CA: ca, CAOnly: *caOnly,
	}, os.Stdout)
}

func run(args []string) error {
	fs := flags("run")
	dir := fs.String("dir", defaultDir(), "state directory")
	toFile := fs.Bool("log", false, "log to agent.log in the state directory instead of standard error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("run: unexpected argument %q", fs.Arg(0))
	}
	if *toFile {
		w := newLazyLog(func() (io.WriteCloser, error) { return openServiceLog(*dir) })
		log.SetOutput(w)
		defer func() {
			log.SetOutput(os.Stderr)
			w.Close()
		}()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Until the process ends, also while it stops: systemd waits for that by
	// another clock.
	linuxsvc.Alive(context.Background(), filedecoy.Stuck)
	err := runAgent(ctx, *dir)
	if errors.Is(err, agent.ErrRestart) {
		return restart()
	}
	return err
}

// guard is hidden: the systemd unit runs the previous binary with it before
// each start, so an update that never gets going is put back (update.Guard).
func guard(args []string) error {
	fs := flags("guard")
	dir := fs.String("dir", defaultDir(), "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	own, err := agent.StartPath()
	if err != nil {
		return err
	}
	exe, ok := strings.CutSuffix(own, ".previous")
	if !ok {
		return errors.New("guard: only the binary kept from before an update runs this")
	}
	back, err := update.Guard(*dir, exe, time.Now())
	if back {
		log.Printf("agent: the updated agent did not run; put the previous agent back")
	}
	return err
}

// runAgent runs the enrolled agent in dir until ctx is done. The console run
// and the Windows service share it.
func runAgent(ctx context.Context, dir string) error {
	cfg, err := state.Load(dir)
	if errors.Is(err, limits.ErrUnreadable) {
		return fmt.Errorf("run: %w", err)
	}
	if err != nil {
		return fmt.Errorf("run: not enrolled in %s: %w", dir, err)
	}
	var ca []byte
	if cfg.CAFile != "" {
		path := cfg.CAFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(cfg.Dir, path)
		}
		if ca, err = wire.ReadCA(path); err != nil {
			return fmt.Errorf("run: %w", err)
		}
	}
	if cfg.CAOnly && len(ca) == 0 {
		return errors.New(`run: "ca_only" in agent.json needs "ca_file"`)
	}
	if agent.Hits, err = hitlog.Open(cfg.LogHits, name, ca); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	defer agent.Hits.Close() // last: no hit follows it
	sp, err := spool.Open(filepath.Join(cfg.Dir, "spool"), agent.DefaultCapacity)
	if err != nil {
		return fmt.Errorf("run: open spool: %w", err)
	}
	defer sp.Close()
	engine, stop := decoyProcess(cfg, agent.Sink(sp))
	defer stop() // runs before sp.Close: no event follows it
	log.Printf("%s %s running (manager %s, bind %s)", name, version, cfg.Manager, cfg.Bind)
	client := wire.NewClient(cfg.Manager, wire.HTTPClient(wire.Timeout, ca))
	if cfg.CAOnly {
		client = wire.NewOnlyClient(cfg.Manager, ca)
	}
	err = agent.Run(ctx, cfg, client, engine, sp)
	log.Print(name + " stopping")
	return err
}

// decoyProcess is who serves the network decoys: a process without rights
// where the host lets the agent have one, else the agent itself, which the
// manager is told.
func decoyProcess(cfg state.Config, sink func(wire.Event)) (agent.Decoys, func()) {
	reason := "switched off in agent.json"
	if cfg.Apart == nil || *cfg.Apart {
		exe, err := agent.StartPath()
		if err == nil {
			var r *apart.Remote
			if r, err = apart.Start(apart.Options{Exe: exe, Version: version, Bind: cfg.Bind,
				Files: listener.Folder(filepath.Join(cfg.Dir, "tls")), Sink: sink}); err == nil {
				agent.Apart, agent.Connects = wire.Apart{On: true}, r.Open()
				log.Print("agent: the network decoys run apart, without rights on this host")
				if r.Open() != "" {
					log.Printf("agent: they could open connections of their own: %s", r.Open())
				}
				return r, r.Close
			}
		}
		reason = err.Error()
	}
	if r := []rune(reason); len(r) > 200 {
		reason = string(r[:200])
	}
	agent.Apart, agent.Connects = wire.Apart{Reason: reason}, "they run with the agent's own rights"
	log.Printf("agent: the network decoys run with the agent's own rights: %s", reason)
	e := listener.New(cfg.Bind, sink)
	return e, e.Close
}

// service manages the Windows service, or is the service (run).
func service(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "install", "run":
		if runtime.GOOS == "linux" && args[0] == "install" {
			return linuxInstall(args[1:])
		}
		fs := flags("service " + args[0])
		dir := fs.String("dir", defaultDir(), "state directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return errUsage
		}
		if args[0] == "run" {
			return serviceRun(*dir)
		}
		given := false
		fs.Visit(func(f *flag.Flag) { given = given || f.Name == "dir" })
		return serviceInstall(*dir, given)
	case "uninstall", "start", "stop":
		if len(args) > 1 {
			return errUsage
		}
		op := map[string]func() error{"uninstall": winsvc.Uninstall, "start": winsvc.Start, "stop": winsvc.Stop}[args[0]]
		if runtime.GOOS == "linux" {
			do := map[string]func(string) error{"uninstall": linuxsvc.Uninstall, "start": linuxsvc.Start, "stop": linuxsvc.Stop}[args[0]]
			op = func() error { return do(name) }
		}
		if err := op(); err != nil {
			return err
		}
		fmt.Printf("service %s: done\n", args[0])
		return nil
	}
	return errUsage
}

// linuxInstall writes the systemd service, limited to what the decoys need,
// and starts it. On a host that has one already it keeps its state directory.
func linuxInstall(args []string) error {
	fs := flags("service install")
	dir := fs.String("dir", "", "state directory (default: the installed service's, else "+defaultDir()+")")
	profiles := fs.Bool("profiles", os.Getenv("DF_AGENT_PROFILES") == "1",
		"let it edit users' profiles, for bait in shell histories and SSH configs (or set DF_AGENT_PROFILES=1)")
	unconfined := fs.Bool("unconfined", os.Getenv("DF_AGENT_UNCONFINED") == "1",
		"run as root without limits, as before 0.2.4 (or set DF_AGENT_UNCONFINED=1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errUsage
	}
	if *dir == "" {
		if *dir, _ = linuxsvc.Existing(name); *dir == "" {
			*dir = defaultDir()
		}
	}
	home, err := filepath.Abs(*dir)
	if err != nil {
		return fmt.Errorf("service install: %w", err)
	}
	cfg, err := state.Load(home)
	if err != nil {
		return fmt.Errorf("service install: not enrolled in %s: %w", home, err)
	}
	exe, err := agent.StartPath()
	if err != nil {
		return fmt.Errorf("service install: %w", err)
	}
	if !*profiles && !*unconfined && crumbs.Placed(home) {
		*profiles = true // Without it the bait there could never be taken off again.
		fmt.Println("bait is placed in users' profiles on this host: the service may go on writing there")
	}
	if err := linuxsvc.Install(linuxsvc.Options{Name: name, Exe: exe, Dir: home, Writable: decoyFolders(cfg.SharedDir),
		Profiles: *profiles, Limited: !*unconfined, Quiet: name != defaultName}, os.Stdout); err != nil {
		return fmt.Errorf("service install: %w", err)
	}
	return nil
}

// decoyFolders are where decoy files go. The agent makes /srv/share itself
// when a plan puts a file there, which takes /srv until it exists.
func decoyFolders(shared string) []string {
	documents := "-" + filedecoy.Documents()
	if _, err := os.Stat(filedecoy.Documents()); err != nil {
		documents = "-" + filepath.Dir(filedecoy.Documents())
	}
	out := []string{documents}
	if shared != "" {
		out = append(out, "-"+shared)
	}
	return out
}

// serviceInstall registers this executable as the service. The service gets
// --dir only when it was given, so it otherwise follows defaultDir.
func serviceInstall(dir string, given bool) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("service install: %w", err)
	}
	if !given {
		dir = ""
	} else if dir, err = filepath.Abs(dir); err != nil {
		return fmt.Errorf("service install: %w", err)
	}
	if err := winsvc.Install(exe, dir); err != nil {
		return err
	}
	fmt.Printf("service install: %s registered\n", winsvc.Name)
	return nil
}

// serviceRun is the entry point the SCM starts. Logs go to agent.log in dir,
// opened at the first line logged: outside the SCM nothing is logged before
// Dispatch fails, so no file is created. When it cannot be opened the service
// still runs, so the SCM gets its status.
func serviceRun(dir string) error {
	w := newLazyLog(func() (io.WriteCloser, error) { return openServiceLog(dir) })
	log.SetOutput(w)
	defer func() {
		log.SetOutput(os.Stderr)
		w.Close()
	}()
	err := winsvc.Dispatch(func(ctx context.Context) error { return runAgent(ctx, dir) })
	if errors.Is(err, winsvc.ErrNotService) {
		return fmt.Errorf("service run: %w; use run in a console", err)
	}
	if errors.Is(err, winsvc.ErrUnsupported) {
		return fmt.Errorf("service run: %w", err)
	}
	if err != nil {
		log.Print(err)
		return fmt.Errorf("service run: %w", err)
	}
	return nil
}

// logState is where a lazyLog is: nothing written yet, writing to its file,
// writing to the fallback after the file failed (retried at most once every
// logRetry), or closed for good.
type logState int

const (
	logUnopened logState = iota
	logOpen
	logFailed
	logClosed
)

// logRetry is how long a lazyLog whose file failed waits before trying to
// open it again.
const logRetry = time.Minute

// lazyLog opens its log at the first write. When the open or a write fails it
// closes the file, writes to fallback (stderr) and tries to open it again at
// most once every logRetry.
type lazyLog struct {
	mu       sync.Mutex
	open     func() (io.WriteCloser, error)
	now      func() time.Time
	fallback io.Writer
	state    logState
	w        io.WriteCloser // set only in logOpen
	failedAt time.Time      // set in logFailed
}

func newLazyLog(open func() (io.WriteCloser, error)) *lazyLog {
	return &lazyLog{open: open, now: time.Now, fallback: os.Stderr}
}

// tryOpen moves logUnopened or logFailed to logOpen or logFailed.
func (l *lazyLog) tryOpen() {
	w, err := l.open()
	if err != nil {
		l.state, l.failedAt = logFailed, l.now()
		return
	}
	l.state, l.w = logOpen, w
}

// fail moves logOpen to logFailed, closing the file.
func (l *lazyLog) fail() {
	l.w.Close()
	l.state, l.w, l.failedAt = logFailed, nil, l.now()
}

func (l *lazyLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch l.state {
	case logUnopened:
		l.tryOpen()
	case logFailed:
		if l.now().Sub(l.failedAt) >= logRetry {
			l.tryOpen()
		}
	}
	if l.state == logOpen {
		n, err := l.w.Write(p)
		if err == nil {
			return n, nil
		}
		l.fail()
	}
	return l.fallback.Write(p)
}

// Close moves any state to logClosed.
func (l *lazyLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.state == logOpen {
		err = l.w.Close()
	}
	l.state, l.w = logClosed, nil
	return err
}

// serviceLogLimit is the size agent.log never passes: before a write would
// take it past, it is renamed over agent.log.1 and a new one started; if the
// rename fails, agent.log starts again empty.
const serviceLogLimit = 10 << 20

// rotatingLog is open (f set) until Close, or until reopening after a
// rotation fails; then it is closed for good and every write is
// os.ErrClosed (lazyLog then falls back and later opens a new one).
type rotatingLog struct {
	mu     sync.Mutex
	path   string
	closed bool
	f      *os.File // set while not closed
	size   int64
}

// openServiceLog opens dir\agent.log for appending, rotated past 10 MiB.
func openServiceLog(dir string) (io.WriteCloser, error) {
	l := &rotatingLog{path: filepath.Join(dir, "agent.log")}
	if err := l.open(0); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *rotatingLog) open(flag int) error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|flag, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

func (l *rotatingLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, os.ErrClosed
	}
	if l.size > 0 && l.size+int64(len(p)) > serviceLogLimit {
		l.f.Close()
		// When the rename fails the log starts again empty, so it stays bounded.
		flag := 0
		if os.Rename(l.path, l.path+".1") != nil {
			flag = os.O_TRUNC
		}
		if err := l.open(flag); err != nil {
			l.closed, l.f = true, nil
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *rotatingLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	err := l.f.Close()
	l.closed, l.f = true, nil
	return err
}

// captureCheck prints which packet capture backend this host has and whether
// the agent can use it, and exits 1 when it cannot: what the capture setup
// scripts run last.
func captureCheck(args []string) error {
	if len(args) != 1 || args[0] != "check" {
		return errUsage
	}
	backend, available, err := pcap.Probe()
	out := map[string]any{"backend": backend, "available": available, "os": runtime.GOOS}
	if err != nil {
		out["problem"] = err.Error()
	}
	json.NewEncoder(os.Stdout).Encode(out)
	if !available {
		os.Exit(1)
	}
	return nil
}
