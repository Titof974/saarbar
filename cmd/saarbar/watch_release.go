//go:build !dev

package main

// watchFlag returns no directory: a release build serves the embedded web assets only.
func watchFlag() *string {
	return new(string)
}
