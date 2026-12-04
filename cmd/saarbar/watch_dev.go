//go:build dev

package main

import "flag"

// watchFlag registers -watch, which only a build with the dev tag accepts.
func watchFlag() *string {
	return flag.String("watch", "",
		"directory the web assets are read from on each request, in place of the embedded ones")
}
