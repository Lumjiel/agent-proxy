package main

import ()

// clip shortens s to at most n bytes, so an upstream error body can be quoted
// without copying a whole file into our response.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
