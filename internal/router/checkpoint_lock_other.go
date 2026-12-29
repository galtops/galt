//go:build !unix

package router

import (
	"errors"
	"fmt"
	"os"
	"time"
)

func acquireCheckpointLock(lockPath string, timeout time.Duration) (func(), error) {
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() {
				_ = os.Remove(lockPath)
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("create checkpoint lock %q: %w", lockPath, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for checkpoint lock %q", lockPath)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
