package cli

import (
	"flag"
	"fmt"
	"os"
	"runtime"
)

type isolationFlags struct {
	enable      bool
	noNet       bool
	noLocalhost bool
	allowHosts  multiStringFlag
	broker      bool
	secrets     multiStringFlag
	vault       string
}

// Share the same argument contract for exec, sandbox and local MCP proxies.
func bindIsolation(fs *flag.FlagSet, always, withBroker bool) *isolationFlags {
	flags := &isolationFlags{enable: always}
	if !always {
		fs.BoolVar(&flags.enable, "sandbox", false, "use OS-specific restrictions (Windows Job Object limits processes only)")
	}
	fs.BoolVar(&flags.noNet, "no-net", false, "request outbound network isolation (macOS or Linux bubblewrap only)")
	fs.BoolVar(&flags.noLocalhost, "no-localhost", false, "also restrict local network endpoints, requires --no-net")
	fs.Var(&flags.allowHosts, "allow-host", "allowed proxy destination, repeatable (only proxy-aware traffic is filtered)")
	if withBroker {
		fs.BoolVar(&flags.broker, "secret-broker", false, "use the local secret broker with the sandbox proxy")
		fs.Var(&flags.secrets, "secret", "vault secret name to use with --secret-broker (repeatable)")
		fs.StringVar(&flags.vault, "vault-dir", "", "vault directory for --secret-broker")
	}
	return flags
}

func (f *isolationFlags) validate() error {
	proxy := f.broker || len(f.allowHosts) > 0
	switch {
	case !f.broker && (f.vault != "" || len(f.secrets) > 0):
		return fmt.Errorf("--secret and --vault-dir require --secret-broker")
	case !f.enable && (proxy || f.noNet || f.noLocalhost):
		return fmt.Errorf("network and secret options require --sandbox")
	case f.noLocalhost && !f.noNet:
		return fmt.Errorf("--no-localhost requires --no-net")
	case f.noNet && proxy:
		return fmt.Errorf("--no-net cannot be combined with proxy destinations or the secret broker")
	case f.noNet && runtime.GOOS == "windows":
		return fmt.Errorf("--no-net unavailable with Windows Job Objects")
	}
	if f.enable && runtime.GOOS == "windows" {
		fmt.Fprintln(os.Stderr, "Windows Job Object limits processes. Filesystem and network access remain available.")
	}
	if proxy && runtime.GOOS != "darwin" {
		fmt.Fprintln(os.Stderr, "Proxy-aware requests are filtered. Direct connections are outside this policy.")
	}
	return nil
}
