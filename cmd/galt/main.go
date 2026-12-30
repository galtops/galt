package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	disableCoreDumpsBestEffort()
	// For interactive `galt chat`, SIGINT (Ctrl-C) is trapped per in-flight turn
	// inside chat.Session so pressing Ctrl-C cancels a running LLM turn without
	// swallowing Ctrl-C on blocking idle TTY reads (Go SA_RESTART).
	sigs := []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
	if len(os.Args) > 1 && os.Args[1] == "chat" {
		sigs = []os.Signal{syscall.SIGTERM, syscall.SIGHUP}
	}
	ctx, stop := signal.NotifyContext(context.Background(), sigs...)
	defer stop()

	app := cli.NewApp()
	if err := app.Run(ctx, os.Args[1:]); err != nil {
		if !cli.IsSilentExitError(err) {
			fmt.Fprintf(os.Stderr, "%s: %v\n", brand.AppName, err)
		}
		return cli.ResolveExitCode(err)
	}
	return cli.ExitOK
}
