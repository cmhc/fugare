//go:build !linux && !darwin

package main

import (
	"errors"
	"os"
)

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func disableEcho(*os.File) (func(), error) {
	return nil, errors.New("terminal echo control is not supported on this platform")
}
