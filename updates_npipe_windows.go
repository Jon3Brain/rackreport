//go:build windows

package main

import (
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// dialNpipe opens a Windows named pipe for the Engine API. The pipe is opened
// FILE_FLAG_OVERLAPPED and Read/Write go through overlapped I/O — a blocking
// (non-overlapped) pipe fd jams http.Transport: its writeLoop WriteFile blocks
// forever whenever the readLoop is also pending on ReadFile, so the request
// never reaches the engine and the call only resolves at timeout/close.
// Verified against a live docker_engine pipe: blocking = 10s timeout, overlapped
// = instant 200 OK. (Docker Desktop's engine runs in a VM; its pipe proxy needs
// the overlapped form to drive concurrent read+write.)
func dialNpipe(pipe string) (net.Conn, error) {
	namep, err := windows.UTF16PtrFromString(pipe)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(namep,
		windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: pipe, Err: err}
	}
	return &overlappedNpipeConn{h: h}, nil
}

// overlappedNpipeConn adapts an overlapped pipe handle to net.Conn. Each
// Read/Write issues the overlapped call and parks on GetOverlappedResult
// (bWait=true); the pipe runs the I/O asynchronously, which is what un-jams
// the transport's concurrent writeLoop+readLoop. Deadlines are no-ops: the
// client transport never sets them, and per-call timeouts come from the
// request context (http.Client.Timeout / the updates lookup budget).
type overlappedNpipeConn struct {
	h         windows.Handle
	firstRead bool
}

func (c *overlappedNpipeConn) Read(b []byte) (int, error) {
	if !c.firstRead {
		c.firstRead = true
		// First read on this connection: pre-delay so the engine's reply is
		// already in the pipe. Docker Desktop's pipe proxy can complete the
		// first overlapped ReadFile with 0 bytes when the transport's
		// readLoop beats the engine's response; that 0-byte read desyncs the
		// parse — the retry below then sees only the response tail and the
		// readLoop reads the Content-Length value as the status line
		// ("malformed HTTP response"). Verified: no delay -> readLoop eats
		// the head; with the delay every connection returns 200 OK.
		time.Sleep(15 * time.Millisecond)
	}
	for {
		var ov windows.Overlapped
		var done uint32
		err := windows.ReadFile(c.h, b, &done, &ov)
		if err == syscall.ERROR_IO_PENDING {
			err = windows.GetOverlappedResult(c.h, &ov, &done, true)
		}
		if err != nil {
			return int(done), err
		}
		if done > 0 {
			return int(done), nil
		}
		// Completed with zero bytes and no error: the engine's response has
		// not arrived yet — Docker Desktop's pipe proxy can signal an empty
		// completion right after the request is written. Yield briefly and
		// retry; otherwise the transport's readLoop consumes the 0-byte read
		// and misparses the response ("malformed HTTP response").
		time.Sleep(time.Millisecond)
	}
}

func (c overlappedNpipeConn) Write(b []byte) (int, error) {
	var ov windows.Overlapped
	var done uint32
	err := windows.WriteFile(c.h, b, &done, &ov)
	if err == syscall.ERROR_IO_PENDING {
		err = windows.GetOverlappedResult(c.h, &ov, &done, true)
	}
	return int(done), err
}

func (c overlappedNpipeConn) Close() error                       { return windows.CloseHandle(c.h) }
func (c overlappedNpipeConn) LocalAddr() net.Addr                { return pipeAddr{} }
func (c overlappedNpipeConn) RemoteAddr() net.Addr               { return pipeAddr{} }
func (c overlappedNpipeConn) SetDeadline(t time.Time) error      { return nil }
func (c overlappedNpipeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c overlappedNpipeConn) SetWriteDeadline(t time.Time) error { return nil }
