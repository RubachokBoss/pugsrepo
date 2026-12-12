//go:build integration

package postgres

// Constructors in production still use zero/nil hooks in integration builds.
// Only same-package test fixtures can inject a callback.
type testHooks struct {
	callback func(point, operation string) error
}

func (h testHooks) reach(point, operation string) error {
	if h.callback != nil {
		return h.callback(point, operation)
	}
	return nil
}
