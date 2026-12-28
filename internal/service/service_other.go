//go:build !windows

package service

import (
	"fmt"
)

// installService is only available on Windows
func installService(_ func() *Config) error {
	return fmt.Errorf("%s is only supported on Windows", InstallCommand)
}

// uninstallService is only available on Windows
func uninstallService() error {
	return fmt.Errorf("%s is only supported on Windows", UninstallCommand)
}

// Run does nothing outside of Windows, where there is no service manager to start the process
func Run(_ *Config) (bool, error) {
	return false, nil
}
