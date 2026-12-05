//go:build !linux

// Package testutil holds helpers shared by unit tests.
package testutil

// ReexecFromAccessibleCopy is a no-op outside Linux.
func ReexecFromAccessibleCopy() {}
