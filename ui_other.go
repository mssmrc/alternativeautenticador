//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
)

func showError(msg string) { fmt.Fprintln(os.Stderr, msg) }

func runUI(url string, quit chan struct{}) {
	fmt.Println("Abra no navegador:", url)
	if os.Getenv("AUTENTICADOR_NO_BROWSER") == "" {
		cmd := "xdg-open"
		if runtime.GOOS == "darwin" {
			cmd = "open"
		}
		exec.Command(cmd, url).Start()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	select {
	case <-quit:
	case <-sig:
	}
}
