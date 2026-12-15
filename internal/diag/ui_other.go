//go:build !windows

package diag

type uiHook struct{}

func (*uiHook) init(*session) {}
func (*uiHook) install()      {}
func (*uiHook) remove()       {}
func (*uiHook) picture()      {}
