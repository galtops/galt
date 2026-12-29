//go:build linux

package chat

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func openLinuxPTYPair(t *testing.T) (master *os.File, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("skipping PTY test (/dev/ptmx unavailable): %v", err)
	}

	var unlock int32 = 0
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		ptmx.Fd(),
		uintptr(0x40045431), // TIOCSPTLCK
		uintptr(unsafe.Pointer(&unlock)),
	); errno != 0 {
		_ = ptmx.Close()
		t.Fatalf("TIOCSPTLCK failed: %v", errno)
	}

	var ptn uint32
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		ptmx.Fd(),
		uintptr(0x80045430), // TIOCGPTN
		uintptr(unsafe.Pointer(&ptn)),
	); errno != 0 {
		_ = ptmx.Close()
		t.Fatalf("TIOCGPTN failed: %v", errno)
	}

	ptsPath := fmt.Sprintf("/dev/pts/%d", ptn)
	pts, err := os.OpenFile(ptsPath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		t.Skipf("skipping PTY test (open %s): %v", ptsPath, err)
	}

	ws := linuxWinSize{Row: 40, Col: 100}
	_, _, _ = syscall.Syscall(
		syscall.SYS_IOCTL,
		pts.Fd(),
		uintptr(0x5414), // TIOCSWINSZ
		uintptr(unsafe.Pointer(&ws)),
	)

	t.Cleanup(func() {
		_ = pts.Close()
		_ = ptmx.Close()
	})
	return ptmx, pts
}

func TestTTYEditorBracketedAndUnbracketedMultilinePaste(t *testing.T) {
	ptmx, pts := openLinuxPTYPair(t)

	// Drain master PTY output asynchronously so kernel PTY write buffers never stall.
	var ptyOut syncBytesBuf
	doneDrain := make(chan struct{})
	go func() {
		defer close(doneDrain)
		var chunk [4096]byte
		for {
			n, err := ptmx.Read(chunk[:])
			if n > 0 {
				_, _ = ptyOut.Write(chunk[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	ed := newTTYEditor(pts, pts)
	if ed == nil {
		t.Fatal("expected non-nil ttyEditor on real Linux PTY")
	}

	pastedMultiline := strings.Join([]string{
		"Can you build me a ansible playbook that will deploy a self hosted kubernetes cluster using kubeadm and install all needed packages on a vm or hardware ",
		"host from scratch? It should be work for ubuntu, rocky, fedora, and arch linux. It should allow for proper control plane clustering with an external loadbalancer and an ",
		"exposed external endpoint/dns name or a clustering method without an external load balancer. This current directory should be where it is built at. Then build a local va",
		"grant set of vms using libvirt as the provider to test this functionality out and prove these playbooks work from start to finish. Continue testing and rebuilding the va",
		"grant vms until this works fully as expected. To validate the external loadbalancer use ha proxy on 1 vm and a hosts file for the dns resolution.",
	}, "\n")

	// 1. Bracketed paste (with trailing newline inside paste) + user types extension + Enter!
	type readResult struct {
		line string
		eof  bool
		err  error
	}
	resCh := make(chan readResult, 1)
	go func() {
		line, eof, err := ed.ReadLine(context.Background(), "galt [config:ansible]> ", true, nil)
		resCh <- readResult{line: line, eof: eof, err: err}
	}()

	// Wait until ReadLine enables DECSET 2004 bracketed paste mode (`\x1b[?2004h`).
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(ptyOut.String(), "\x1b[?2004h") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(ptyOut.String(), "\x1b[?2004h") {
		t.Fatalf("expected ReadLine to emit ESC[?2004h bracketed paste enable; got: %q", ptyOut.String())
	}

	// Paste all 5 lines wrapped in ESC[200~ ... \n ... ESC[201~ (with trailing newline in clipboard).
	if _, err := ptmx.Write([]byte("\x1b[200~" + pastedMultiline + "\n\x1b[201~")); err != nil {
		t.Fatal(err)
	}

	// Confirm ReadLine did NOT submit prematurely after bracketed paste!
	select {
	case premature := <-resCh:
		t.Fatalf("bracketed paste must NOT auto-submit before user presses Enter! got: %+v", premature)
	case <-time.After(60 * time.Millisecond):
	}

	// User appends an extra phrase and presses Enter.
	if _, err := ptmx.Write([]byte(" Also include README.md.\r")); err != nil {
		t.Fatal(err)
	}

	select {
	case r1 := <-resCh:
		if r1.err != nil || r1.eof {
			t.Fatalf("ReadLine 1 failed: %+v", r1)
		}
		want1 := pastedMultiline + " Also include README.md."
		if r1.line != want1 {
			t.Fatalf("ReadLine 1 mismatch:\ngot:  %q\nwant: %q", r1.line, want1)
		}
		if len(ed.pending) != 0 {
			t.Fatalf("expected 0 leftover pending bytes after bracketed paste submit, got %d: %q", len(ed.pending), string(ed.pending))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for bracketed paste ReadLine to return after Enter")
	}

	// 2. Unbracketed multi-line paste burst fallback (terminal without ESC[200~).
	go func() {
		line, eof, err := ed.ReadLine(context.Background(), "galt [config:ansible]> ", true, nil)
		resCh <- readResult{line: line, eof: eof, err: err}
	}()
	time.Sleep(25 * time.Millisecond)

	if _, err := ptmx.Write([]byte(pastedMultiline + "\r")); err != nil {
		t.Fatal(err)
	}

	select {
	case r2 := <-resCh:
		if r2.err != nil || r2.eof {
			t.Fatalf("ReadLine 2 failed: %+v", r2)
		}
		if r2.line != pastedMultiline {
			t.Fatalf("unbracketed paste burst split prompt!\ngot:  %q\nwant: %q", r2.line, pastedMultiline)
		}
		if len(ed.pending) != 0 {
			t.Fatalf("expected 0 leftover pending bytes after unbracketed paste, got %d", len(ed.pending))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for unbracketed paste ReadLine")
	}
}

func TestTTYEditorTrailingSpaceCompletionDoesNotAutoSubmit(t *testing.T) {
	ptmx, pts := openLinuxPTYPair(t)

	var ptyOut syncBytesBuf
	go func() {
		var chunk [4096]byte
		for {
			n, err := ptmx.Read(chunk[:])
			if n > 0 {
				_, _ = ptyOut.Write(chunk[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	ed := newTTYEditor(pts, pts)
	if ed == nil {
		t.Fatal("expected non-nil ttyEditor on real Linux PTY")
	}

	completeFn := func(_ context.Context, line string) []CompletionItem {
		if line == "/key " || line == "/key set chat" {
			return []CompletionItem{
				{Display: "status", InsertText: "/key status", Description: "Show status"},
				{Display: "set chatgpt ", InsertText: "/key set chatgpt ", Description: "Set ChatGPT BYOK key"},
			}
		}
		return nil
	}

	type readResult struct {
		line string
		eof  bool
		err  error
	}
	resCh := make(chan readResult, 1)
	go func() {
		line, eof, err := ed.ReadLine(context.Background(), "galt [lang:go]> ", true, completeFn)
		resCh <- readResult{line: line, eof: eof, err: err}
	}()

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(ptyOut.String(), "\x1b[?2004h") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Type `/key `, navigate Down (`\x1b[B`) to `set chatgpt ` (InsertText ends with " "), and press Enter (`\r`).
	if _, err := ptmx.Write([]byte("/key \x1b[B\r")); err != nil {
		t.Fatal(err)
	}

	// Accepting `set chatgpt ` MUST NOT submit the line yet!
	select {
	case premature := <-resCh:
		t.Fatalf("completion ending with trailing space must NOT auto-submit Enter! got: %+v", premature)
	case <-time.After(60 * time.Millisecond):
	}

	// Now user types their API key and presses Enter to submit.
	if _, err := ptmx.Write([]byte("sk-proj-test-key\r")); err != nil {
		t.Fatal(err)
	}

	select {
	case res := <-resCh:
		if res.err != nil || res.eof {
			t.Fatalf("ReadLine failed: %+v", res)
		}
		if res.line != "/key set chatgpt sk-proj-test-key" {
			t.Fatalf("ReadLine = %q, want %q", res.line, "/key set chatgpt sk-proj-test-key")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ReadLine submit")
	}
}

type syncBytesBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBytesBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBytesBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
