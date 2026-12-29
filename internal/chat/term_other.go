//go:build !linux

package chat

import (
	"errors"
	"os"
)

func isRealTerminalFile(_ *os.File) bool {
	return false
}

func enableRawMode(_ int) (func(), error) {
	return nil, errors.New("raw mode unsupported on this platform")
}

func terminalColumns(_ int) int {
	return 100
}

func hasInputWithin(_ int, _ int) bool {
	return false
}

type fdPoller struct{}

func newFDPoller(_ *os.File) (*fdPoller, error) {
	return nil, errors.New("epoll unsupported on this platform")
}

func (p *fdPoller) WaitReadable() (bool, error) {
	return false, errors.New("epoll unsupported on this platform")
}

func (p *fdPoller) Wake()  {}
func (p *fdPoller) Close() {}
