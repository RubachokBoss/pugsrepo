//go:build !integration

package postgres

// Production has no callable failpoint, exported setter, environment toggle or
// HTTP backdoor. The integration implementation is excluded from normal builds.
type testHooks struct{}

func (testHooks) reach(point, operation string) error { return nil }
