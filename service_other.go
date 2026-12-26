//go:build !windows

package main

import (
	"fmt"
)

// installService is only available on Windows
func installService() error {
	return fmt.Errorf("%s is only supported on Windows", installServiceCommand)
}

// uninstallService is only available on Windows
func uninstallService() error {
	return fmt.Errorf("%s is only supported on Windows", uninstallServiceCommand)
}

// runAsService does nothing outside of Windows, where there is no service manager to start the process
func runAsService(_ *Options) (bool, error) {
	return false, nil
}
