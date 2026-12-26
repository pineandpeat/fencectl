package mcpguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// Re-exec only the test binary as a disposable server. The Go test harness
// prints its own status on stdout, so leave before it can pollute the wire.
func TestLocalStdioFixture(t *testing.T) {
	switch os.Getenv("FENCECTL_FIXTURE_STDIO") {
	case "quit":
		os.Exit(0)
	case "respond":
		fmt.Fprintln(os.Stdout, readyNotification)
		os.Exit(0)
	case "echo":
		_, err := io.Copy(os.Stdout, os.Stdin)
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func TestRealStdioProcessPropagatesFailures(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := []string{exe, "-test.run=^TestLocalStdioFixture$"}
	sentinel := errors.New("endpoint gone")
	for _, mode := range []string{"echo", "respond", "read-error", "write-error"} {
		t.Run(mode, func(t *testing.T) {
			input := io.Reader(strings.NewReader(readyNotification + "\n"))
			var buf bytes.Buffer
			output := io.Writer(&buf)
			server := mode
			switch mode {
			case "read-error":
				server = "echo"
				input = iotest.ErrReader(sentinel)
			case "write-error":
				server = "respond"
				output = failedWriter{sentinel}
			case "respond":
				input = strings.NewReader("")
			}
			t.Setenv("FENCECTL_FIXTURE_STDIO", server)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := (&Proxy{}).Run(ctx, input, output, io.Discard, cmd)
			if strings.HasSuffix(mode, "error") {
				if !errors.Is(err, sentinel) {
					t.Errorf("expected endpoint error, got %v", err)
				}
			} else if err != nil || buf.String() != readyNotification+"\n" {
				t.Errorf("wire %q err=%v", buf.String(), err)
			}
		})
	}
}

func TestStdioServerExitReleasesIdleClient(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"quit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			value := "quit"
			if mode == "cancel" {
				value = "echo"
			}
			t.Setenv("FENCECTL_FIXTURE_STDIO", value)
			input, writer := io.Pipe()
			defer input.Close()
			defer writer.Close()
			done := make(chan error, 1)
			go func() {
				done <- (&Proxy{}).Run(ctx, input, io.Discard, io.Discard, []string{exe, "-test.run=^TestLocalStdioFixture$"})
			}()
			if mode == "cancel" {
				if _, err := io.WriteString(writer, readyNotification+"\n"); err != nil {
					t.Fatal(err)
				}
				cancel()
			}
			select {
			case err := <-done:
				if (mode == "quit") != (err == nil) {
					t.Errorf("unexpected termination: %v", err)
				}
			case <-time.After(6 * time.Second):
				cancel()
				_ = writer.Close()
				<-done
				t.Fatal("idle client input kept the proxy alive")
			}
		})
	}
}
