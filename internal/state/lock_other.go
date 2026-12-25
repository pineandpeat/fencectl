//go:build !unix

package state

func lockStateFile(_ string) (func(), error) {
	return func() {}, nil
}
