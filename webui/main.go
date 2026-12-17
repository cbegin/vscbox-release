// vscbox-ui: the VSCBox web console. Started by `vscbox ui`,
// which passes its own path so the console runs exactly the vscbox that
// started it. It runs in the foreground and stops with ctrl-C.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/cbegin/vscbox/webui/internal/agent"
	"github.com/cbegin/vscbox/webui/internal/api"
	"github.com/cbegin/vscbox/webui/internal/auth"
	"github.com/cbegin/vscbox/webui/internal/cli"
	"github.com/cbegin/vscbox/webui/internal/store"
	"github.com/cbegin/vscbox/webui/internal/uivault"
	"github.com/cbegin/vscbox/webui/web"
)

// DefaultPort: above the privileged ports, below macOS's ephemeral range
// (49152–65535), clear of AirPlay (5000, 7000), the usual dev-server ports and
// the workspaces' own, which start at 8443.
const DefaultPort = 7300

// ListenAddr is the one address the console listens on: the IPv6 loopback, as
// a literal. Not `localhost`, which resolves to whichever address comes first,
// and never `[::]`, which accepts IPv4 too. Lima forwards the VM to the Mac's
// IPv4 127.0.0.1; a listener on ::1 alone is not there to receive it.
// A second layer under the passkey, never instead of it.
func ListenAddr(port int) string { return "[::1]:" + strconv.Itoa(port) }

// ValidPort: 1024–49151 only.
func ValidPort(p int) error {
	if p < 1024 || p > 49151 {
		return fmt.Errorf("--port must be from 1024 to 49151 (got %d): above the privileged ports and below macOS's ephemeral range", p)
	}
	return nil
}

// newConsole builds the console server, wires session-to-vault lifecycle
// cleanup, and starts the background session sweeper until ctx is cancelled.
// Factored out of main so the server wiring can be constructed independently.
func newConsole(ctx context.Context, port int, vscbox, userHome, vscboxHome, path string, sweepInterval time.Duration, logger *log.Logger) (*api.Server, error) {
	origin := fmt.Sprintf("http://localhost:%d", port)
	am, err := auth.New(auth.RP{ID: "localhost", Origin: origin}, filepath.Join(vscboxHome, "ui"))
	if err != nil {
		return nil, err
	}
	vh := uivault.New(vscboxHome)
	ag := agent.New(vh, vscbox)
	ag.ConsolePID = os.Getpid()
	st, err := store.Open(filepath.Join(vscboxHome, "ui"))
	if err != nil {
		return nil, err
	}
	runner := cli.Runner{Vscbox: vscbox, Home: userHome, VscboxHome: vscboxHome, Path: path}
	jobs, err := cli.OpenJobs(runner, filepath.Join(vscboxHome, "ui", "jobs"))
	if err != nil {
		return nil, err
	}
	static, err := fs.Sub(web.FS, ".")
	if err != nil {
		return nil, err
	}
	srv := &api.Server{
		Port:   port,
		Auth:   am,
		CLI:    runner,
		Jobs:   jobs,
		Vault:  vh,
		Agent:  ag,
		Static: static,
		Log:    logger,
		Store:  st,
	}
	srv.Start(ctx, sweepInterval)
	return srv, nil
}

func main() {
	port := flag.Int("port", DefaultPort, "the port to listen on, 1024-49151")
	enrol := flag.Bool("enrol", false, "print a new one-time enrolment link, to add or replace a passkey")
	vscbox := flag.String("vscbox", "", "the vscbox to run (vscbox ui passes its own path)")
	home := flag.String("vscbox-home", "", "vscbox's home, ~/.vscbox (vscbox ui passes it)")
	flag.Parse()
	logger := log.New(os.Stderr, "vscbox ui: ", log.Ltime)

	if err := ValidPort(*port); err != nil {
		fail(err)
	}
	if *vscbox == "" || !filepath.IsAbs(*vscbox) {
		fail(errors.New("run this with `vscbox ui`, which passes the vscbox to run (--vscbox)"))
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		fail(err)
	}
	if *home == "" {
		*home = filepath.Join(userHome, ".vscbox")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv, err := newConsole(ctx, *port, *vscbox, userHome, *home, os.Getenv("PATH"), 30*time.Second, logger)
	if err != nil {
		fail(err)
	}
	defer srv.Vault.Lock()
	origin := fmt.Sprintf("http://localhost:%d", *port)

	// A port that is taken is a stop, not a reason to pick another behind
	// your back.
	ln, err := net.Listen("tcp", ListenAddr(*port))
	if err != nil {
		fail(fmt.Errorf("could not listen on %s: %w. Is another process using that port? Choose another with --port (only one vscbox ui runs per VSCBOX_HOME)", ListenAddr(*port), err))
	}
	defer ln.Close()

	sockPath := filepath.Join(*home, "ui", "agent.sock")
	if err := srv.Agent.Listen(sockPath); err != nil {
		fail(err)
	}
	defer srv.Agent.Close()

	fmt.Printf("vscbox ui: listening on %s (IPv6 loopback only)\n", ListenAddr(*port))
	if !srv.Auth.Enrolled() || *enrol {
		tok := srv.Auth.OpenEnrolment()
		if !srv.Auth.Enrolled() {
			fmt.Println("vscbox ui: no passkey enrolled yet.")
		} else {
			fmt.Println("vscbox ui: a new enrolment link, to add or replace a passkey.")
		}
		fmt.Printf("Open %s/#enrol=%s   (valid for 10 minutes, once)\n", origin, tok)
	} else {
		fmt.Printf("Open %s/\n", origin)
	}
	fmt.Println("ctrl-C stops it.")

	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		// No WriteTimeout: streams (logs, jobs) are long-lived by design.
	}
	go func() {
		<-ctx.Done()
		srv.Vault.Lock()
		_ = srv.Agent.Close()
		logger.Printf("stopping: interrupting running jobs, up to 10 seconds")
		// ctrl-C here interrupts what the console started, as ctrl-C in a
		// terminal would; the next `vscbox ui` lists each as interrupted, with
		// the command to run again.
		srv.Jobs.Shutdown(10 * time.Second)
		shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hs.Shutdown(shut)
	}()
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "vscbox ui: "+err.Error())
	os.Exit(1)
}
