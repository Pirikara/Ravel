//go:build !windows

package main

import "github.com/mattn/go-isatty"

func helpTerminalColor(fd uintptr) (bool, func()) {
	return isatty.IsTerminal(fd), nil
}
