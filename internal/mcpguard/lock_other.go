//go:build !unix

package mcpguard

func lockMCPFile(_ string) (func(), error) {
	return func() {}, nil
}
