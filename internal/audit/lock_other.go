//go:build !unix

package audit

func lockFile(_ string) (func(), error) {
	return func() {}, nil
}
