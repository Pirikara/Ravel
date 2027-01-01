package main

import (
	"github.com/mattn/go-isatty"
	"golang.org/x/sys/windows"
)

func helpTerminalColor(fd uintptr) (bool, func()) {
	handle := windows.Handle(fd)
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		// Cygwin and MSYS terminals handle color through a pipe.
		return isatty.IsCygwinTerminal(fd), nil
	}

	const ansiMode = windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if mode&ansiMode == ansiMode {
		return true, nil
	}
	if err := windows.SetConsoleMode(handle, mode|ansiMode); err != nil {
		return false, nil
	}
	return true, func() {
		_ = windows.SetConsoleMode(handle, mode)
	}
}
