//go:build !linux

package main

// newQueueEvents is the poll off Linux (macOS: launchd's QueueDirectories
// with --drain is the native fit; --watch polls).
func newQueueEvents(dir string) (queueEvents, error) { return newPollEvents(), nil }
