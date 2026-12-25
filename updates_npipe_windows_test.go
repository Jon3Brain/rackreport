//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestSocketDockerClientNpipeRoundTrip proves the named-pipe path end to
// end: a real Windows pipe server, the client's overlapped CreateFile dial
// through http.Transport, and container parsing. The endpoint uses the
// 3-slash shorthand, exercising the path normalization.
func TestSocketDockerClientNpipeRoundTrip(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\rr-npipe-test-%d`, os.Getpid())
	namep, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(namep,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT,
		1, 65536, 65536, 0, nil)
	if err != nil {
		t.Fatalf("CreateNamedPipe %s: %v", name, err)
	}
	defer windows.CloseHandle(h)
	go func() {
		// The client may connect before ConnectNamedPipe runs — then it
		// returns ERROR_PIPE_CONNECTED, which is a success for us.
		if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
			return
		}
		f := os.NewFile(uintptr(h), name)
		defer f.Close()
		// Response FIRST: the client's readLoop is already pending on Read,
		// so this write completes immediately. (A read-first fake server
		// deadlocks against http.Transport: the request WriteFile blocks
		// waiting for a reader while this goroutine blocks waiting for data,
		// and both only resolve when the connection closes.) The request
		// drain afterwards is best-effort — it may EOF if the client closed.
		body := `[{"Names":["/nginx"],"Image":"nginx:1.25","ImageID":"sha256:abc"}]`
		fmt.Fprintf(f, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		buf := make([]byte, 4096)
		_, _ = f.Read(buf)
	}()
	client, err := newSocketDockerClient("npipe://./pipe/rr-npipe-test-"+fmt.Sprint(os.Getpid()), time.Second)
	if err != nil {
		t.Fatalf("npipe endpoint refused: %v", err)
	}
	containers, err := client.ListRunningContainers(context.Background())
	if err != nil || len(containers) != 1 {
		t.Fatalf("ListRunningContainers over npipe = (%+v, %v)", containers, err)
	}
	if containers[0].Name != "nginx" || containers[0].Image != "nginx:1.25" || containers[0].ImageID != "sha256:abc" {
		t.Errorf("unexpected container parsing over npipe: %+v", containers[0])
	}
}
