//go:build windows

package main

import (
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
)

var (
	user32         = syscall.NewLazyDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
)

func showError(msg string) {
	t, _ := syscall.UTF16PtrFromString(appName)
	m, _ := syscall.UTF16PtrFromString(msg)
	procMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
}

// runUI opens the app in its own window (Microsoft Edge WebView2, built into
// Windows 10/11). If WebView2 is missing it falls back to the default browser.
func runUI(url string, quit chan struct{}) {
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  filepath.Join(dataDir(), "webview"),
		WindowOptions: webview2.WindowOptions{
			Title:  appName,
			Width:  480,
			Height: 760,
			IconId: 1,
			Center: true,
		},
	})
	if w == nil {
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		<-quit
		return
	}
	defer w.Destroy()
	go func() {
		<-quit
		w.Dispatch(w.Terminate)
	}()
	w.Navigate(url)
	w.Run()
}
