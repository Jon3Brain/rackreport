//go:build !windows

package main

import (
	"net"
	"os"
	"time"
)

// dialNpipe opens a named pipe on non-Windows platforms. Named pipes are a
// Windows construct, so this path is only reached if DOCKER_HOST (or config)
// explicitly says npipe://... — os.OpenFile on the path is the best-effort
// fallback and will normally fail, surfacing the "start Docker Desktop" hint.
func dialNpipe(pipe string) (net.Conn, error) {
	f, err := os.OpenFile(pipe, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return pipeConn{f}, nil
}

// pipeConn adapts an opened named-pipe file handle to net.Conn (non-Windows;
// see updates_npipe_windows.go for the overlapped Windows version that
// un-jams http.Transport).
type pipeConn struct{ f *os.File }

func (c pipeConn) Read(b []byte) (int, error)         { return c.f.Read(b) }
func (c pipeConn) Write(b []byte) (int, error)        { return c.f.Write(b) }
func (c pipeConn) Close() error                       { return c.f.Close() }
func (c pipeConn) LocalAddr() net.Addr                { return pipeAddr{} }
func (c pipeConn) RemoteAddr() net.Addr               { return pipeAddr{} }
func (c pipeConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c pipeConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c pipeConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }
