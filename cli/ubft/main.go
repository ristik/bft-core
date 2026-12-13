package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/unicitynetwork/bft-core/cli/ubft/cmd"
	"github.com/unicitynetwork/bft-core/core/observability"
)

func main() {
	ctx := quitSignalContext()
	err := cmd.New(observability.NewFactory()).Execute(ctx)
	os.Exit(commandExitCode(ctx, err, os.Stderr))
}

func commandExitCode(ctx context.Context, err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	quit := errors.Is(context.Cause(ctx), errQuitSignal)
	if quit && onlyQuitCancellation(err) {
		return 0
	}

	var coded interface {
		ExitCode() int
		Silent() bool
	}
	// A failure during signal-driven shutdown must always be visible.
	if !quit && errors.As(err, &coded) {
		// validator status --exit-code has already printed its verdict.
		if !coded.Silent() {
			fmt.Fprintln(stderr, "Error:", err)
		}
		return coded.ExitCode()
	}
	fmt.Fprintln(stderr, "Error:", err)
	return 1
}

func onlyQuitCancellation(err error) bool {
	switch err {
	case context.Canceled, errQuitSignal:
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		for _, cause := range causes {
			if !onlyQuitCancellation(cause) {
				return false
			}
		}
		return len(causes) != 0
	}
	wrapped := errors.Unwrap(err)
	return wrapped != nil && onlyQuitCancellation(wrapped)
}

var errQuitSignal = errors.New("received quit signal")

/*
quitSignalContext returns context.Context which will be cancelled (with cause errQuitSignal)
when one of the quit signals is sent to the program
*/
func quitSignalContext() context.Context {
	ctx, cancel := context.WithCancelCause(context.Background())

	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(sigChan)
		sig := <-sigChan
		cancel(fmt.Errorf("%s: %w", sig, errQuitSignal))
	}()

	return ctx
}
