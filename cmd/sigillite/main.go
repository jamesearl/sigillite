// Command sigillite serves an instance config, checks one without serving, or makes a consumer key.
//
//	sigillite serve --config PATH
//	sigillite check --config PATH [--running PATH]
//	sigillite key new --out PATH [--consumer ID --upstream ID] [--config PATH]
//
// A config fault prints one JSON line on stderr and exits 2. serve stops on SIGTERM or SIGINT once open connections
// finish, and exits 0; a listener whose accept keeps failing (gateway.AcceptGiveUp) stops it the same way with exit
// 1, so a supervisor restarts it. While serving, the config and every file it names are polled and a changed, valid
// set is applied without a restart (package reload); check loads the files exactly as that reload does. A reload
// never opens, moves or closes a listener: an added or moved upstream, or a changed listen host, waits for a
// restart, and a removed upstream's listener answers every request 401 until one. The reload_ok
// line lists those in restart_needed. Plain check cannot see the listeners a process holds and says so; with
// --running, the config the serving process started with (only its listeners are read), check lists in
// restart_needed exactly what a reload of the checked config would. See the Keys page at
// https://jamesearl.github.io/sigillite/ for key new and how to rotate a key.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jamesearl/sigillite/config"
	"github.com/jamesearl/sigillite/gateway"
	"github.com/jamesearl/sigillite/logline"
	"github.com/jamesearl/sigillite/reload"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage: sigillite serve --config PATH
       sigillite check --config PATH [--running PATH]
       sigillite key new --out PATH [--consumer ID --upstream ID] [--config PATH]

key new writes a new consumer key to PATH (mode 0600) and prints its sha256 digest and the grant's keys entry.
`

func ts() string {
	return logline.Timestamp()
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 1 && args[0] == "key" && args[1] == "new" {
		return keyNew(args[2:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "serve" && args[0] != "check" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "instance config file")
	running := ""
	if args[0] == "check" {
		fs.StringVar(&running, "running", "", "the config the serving process started with")
	}
	if err := fs.Parse(args[1:]); err != nil || *path == "" || fs.NArg() != 0 || given(fs, "running") && running == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	errlog := logline.NewLogger(stderr, logline.NewScrubber(nil))
	inst, snap, err := reload.Load(*path, config.ReadFile)
	if err != nil {
		errlog.Write(logline.New().Str("ts", ts()).Str("event", "config_error").Str("error", err.Error()))
		return 2
	}
	out := logline.NewLogger(stdout, logline.NewScrubber(nil))
	if args[0] == "check" {
		rec := reload.Summary(logline.New().Str("ts", ts()).Str("event", "config_ok"), inst).
			Str("expires", inst.Expires.Format(time.RFC3339Nano))
		if running == "" {
			rec.Str("listeners", "not compared; check --running PATH lists what a reload leaves for a restart")
		} else {
			bound, err := config.LoadListeners(running, config.ReadFile)
			if err != nil {
				errlog.Write(logline.New().Str("ts", ts()).Str("event", "config_error").Str("error", "running config: "+err.Error()))
				return 2
			}
			rec.Strs("restart_needed", bound.Restart(inst.Listeners()))
		}
		out.Write(rec)
		return 0
	}
	return serve(*path, inst, snap, stdout, errlog)
}

func given(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}

func serve(path string, inst *config.Instance, snap reload.Snapshot, stdout io.Writer, errlog *logline.Logger) int {
	g := gateway.New(inst, gateway.Options{Out: stdout})
	listeners, err := g.Listen()
	if err != nil {
		errlog.Write(logline.New().Str("ts", ts()).Str("event", "listen_error").Str("error", err.Error()))
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	g.LogStart(listeners)
	failed := g.Serve(listeners)
	watch, unwatch := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		reload.New(path, config.ReadFile, snap, g.Reload, g.Log).Run(watch, reload.Interval)
	}()
	code := await(ctx, failed)
	unwatch()
	<-watched
	grace, cancel := context.WithTimeout(context.Background(), g.Grace())
	defer cancel()
	g.Shutdown(grace)
	return code
}

func await(ctx context.Context, failed <-chan error) int {
	select {
	case <-ctx.Done():
		return 0
	case <-failed:
		return 1
	}
}
