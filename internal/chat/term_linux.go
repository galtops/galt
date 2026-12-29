//go:build linux

package chat

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

const (
	ioctlReadTermios  = 0x5401 // TCGETS
	ioctlWriteTermios = 0x5402 // TCSETS
	ioctlGetWinSize   = 0x5413 // TIOCGWINSZ
)

type linuxWinSize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func getTermios(fd int) (syscall.Termios, error) {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(ioctlReadTermios),
		uintptr(unsafe.Pointer(&t)),
	)
	if errno != 0 {
		return syscall.Termios{}, errno
	}
	return t, nil
}

func setTermios(fd int, t *syscall.Termios) error {
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(ioctlWriteTermios),
		uintptr(unsafe.Pointer(t)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func isRealTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := getTermios(int(f.Fd()))
	return err == nil
}

// enableRawMode switches fd into character-at-a-time raw input mode while
// preserving output newline processing (OPOST/ONLCR) so ANSI dropdown rendering
// and normal writes stay aligned. The returned closure restores original flags.
func enableRawMode(fd int) (func(), error) {
	orig, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	raw := orig
	raw.Iflag &^= syscall.BRKINT | syscall.ICRNL | syscall.INPCK | syscall.ISTRIP | syscall.IXON
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.IEXTEN | syscall.ISIG
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0

	if err := setTermios(fd, &raw); err != nil {
		return nil, err
	}
	return func() {
		_ = setTermios(fd, &orig)
	}, nil
}

func terminalColumns(fd int) int {
	var ws linuxWinSize
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(ioctlGetWinSize),
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno != 0 || ws.Col == 0 {
		return 100
	}
	cols := int(ws.Col)
	if cols < 36 {
		return 36
	}
	if cols > 240 {
		return 240
	}
	return cols
}

func hasInputWithin(fd int, timeoutMS int) bool {
	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return false
	}
	defer func() { _ = syscall.Close(epfd) }()

	ev := syscall.EpollEvent{
		Events: syscall.EPOLLIN | syscall.EPOLLHUP,
		Fd:     int32(fd),
	}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, fd, &ev); err != nil {
		return false
	}
	var out [1]syscall.EpollEvent
	n, err := syscall.EpollWait(epfd, out[:], timeoutMS)
	return err == nil && n > 0
}

// fdPoller waits for readability on targetFD (e.g. os.Stdin or an os.Pipe in
// tests) while allowing instant wakeup via Wake() with zero lingering blocked
// Read syscalls when an active LLM turn finishes.
type fdPoller struct {
	epfd     int
	targetFD int
	wakeR    *os.File
	wakeW    *os.File
}

func newFDPoller(target *os.File) (*fdPoller, error) {
	if target == nil {
		return nil, errors.New("nil file")
	}
	targetFD := int(target.Fd())
	epfd, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}

	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		_ = syscall.Close(epfd)
		return nil, err
	}
	wakeRFD := int(wakeR.Fd())

	evTarget := syscall.EpollEvent{
		Events: syscall.EPOLLIN | syscall.EPOLLHUP | syscall.EPOLLERR,
		Fd:     int32(targetFD),
	}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, targetFD, &evTarget); err != nil {
		_ = wakeR.Close()
		_ = wakeW.Close()
		_ = syscall.Close(epfd)
		return nil, err
	}

	evWake := syscall.EpollEvent{
		Events: syscall.EPOLLIN | syscall.EPOLLHUP,
		Fd:     int32(wakeRFD),
	}
	if err := syscall.EpollCtl(epfd, syscall.EPOLL_CTL_ADD, wakeRFD, &evWake); err != nil {
		_ = wakeR.Close()
		_ = wakeW.Close()
		_ = syscall.Close(epfd)
		return nil, err
	}

	return &fdPoller{
		epfd:     epfd,
		targetFD: targetFD,
		wakeR:    wakeR,
		wakeW:    wakeW,
	}, nil
}

// WaitReadable blocks until targetFD has bytes ready to read (returns true) or
// Wake() is called (returns false).
func (p *fdPoller) WaitReadable() (bool, error) {
	var events [2]syscall.EpollEvent
	wakeFD := int32(p.wakeR.Fd())
	for {
		n, err := syscall.EpollWait(p.epfd, events[:], -1)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return false, err
		}
		targetReady := false
		for i := 0; i < n; i++ {
			if events[i].Fd == wakeFD {
				return false, nil
			}
			if events[i].Fd == int32(p.targetFD) {
				targetReady = true
			}
		}
		if targetReady {
			return true, nil
		}
	}
}

func (p *fdPoller) Wake() {
	if p != nil && p.wakeW != nil {
		_, _ = p.wakeW.Write([]byte{1})
	}
}

func (p *fdPoller) Close() {
	if p == nil {
		return
	}
	if p.wakeW != nil {
		_ = p.wakeW.Close()
	}
	if p.wakeR != nil {
		_ = p.wakeR.Close()
	}
	if p.epfd >= 0 {
		_ = syscall.Close(p.epfd)
		p.epfd = -1
	}
}
