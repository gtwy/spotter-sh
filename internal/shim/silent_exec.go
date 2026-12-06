// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package shim

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/gtwy/spotter-sh/internal/engine"
)

// execSilent replaces this process with the real binary so the shell's
// background pid and signals are the command itself. The judge is already
// running and is not a child of this process. The exit pipe is closed
// without a status, which the judge records as unknown. If Exec fails,
// the command is started in this process group and SIGINT, SIGTERM,
// SIGHUP, and SIGQUIT are forwarded.
func execSilent(real string, argv, env []string, exitW *os.File) int {
	if len(argv) > 0 {
		env = childEnv(argv[0], env)
	}
	runtime.LockOSThread()
	if err := engine.DropThread(); err != nil {
		fmt.Fprintf(os.Stderr, "Shell Spotter failed; command not run; see log; a human can run it by hand or fix the spotter\n")
		finishJudge(exitW, 122)
		return 122
	}
	if exitW != nil {
		exitW.Close()
	}
	if err := syscall.Exec(real, argv, env); err != nil {
		return runChild(real, argv, env)
	}
	return 0
}

func startInGroup(real string, argv, env []string) (*os.Process, error) {
	files := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	if pgid, err := syscall.Getpgid(0); err == nil {
		proc, err := os.StartProcess(real, argv, &os.ProcAttr{
			Env:   env,
			Files: files,
			Sys:   &syscall.SysProcAttr{Setpgid: true, Pgid: pgid},
		})
		if err == nil {
			return proc, nil
		}
	}
	return os.StartProcess(real, argv, &os.ProcAttr{Env: env, Files: files})
}

func forwardSignals(proc *os.Process) func() {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case s, ok := <-ch:
				if !ok {
					return
				}
				_ = proc.Signal(s)
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}
