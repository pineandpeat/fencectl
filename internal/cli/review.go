package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/pineandpeat/fencectl/internal/review"
	"golang.org/x/term"
)

const reviewUsage = `usage: fencectl review [--json | --apply] --from draft.txt target.txt
  Requires review_edits: true and a base policy that permits both files.
  Supply one complete replacement in a separate existing project file.
  Preview in your own terminal. JSON and redirected previews show counts only.
  --apply repeats the preview and requires a fresh terminal confirmation.`

func runReview(args []string) int {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "replacement file")
	apply := fs.Bool("apply", false, "ask before replacing")
	asJSON := fs.Bool("json", false, "counts only")
	err := fs.Parse(args)
	if err == flag.ErrHelp {
		fmt.Println(reviewUsage)
		return 0
	}
	if err != nil || fs.NArg() != 1 || *from == "" || (*apply && *asJSON) {
		fmt.Fprintln(os.Stderr, reviewUsage)
		return 2
	}
	plan, err := review.Prepare(fs.Arg(0), *from)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fencectl:", err)
		return 10
	}
	if !*apply {
		s := plan.Summary()
		switch {
		case *asJSON:
			if json.NewEncoder(os.Stdout).Encode(s) != nil {
				return 2
			}
		case term.IsTerminal(int(os.Stdout.Fd())):
			fmt.Print(plan.Preview())
			fmt.Println("Preview only. No file changed.")
		default:
			fmt.Printf("Preview only (-%d +%d). Use a terminal to see the changed lines.\n", s.Removed, s.Added)
		}
		return 0
	}

	if !approvalTerminal(os.Stdin, os.Stderr) {
		fmt.Fprintln(os.Stderr, "fencectl: review --apply needs your own interactive terminal for input and preview")
		return 11
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return applyReview(ctx, plan, os.Stdin, os.Stderr)
}

func approvalTerminal(input, output *os.File) bool {
	if !term.IsTerminal(int(input.Fd())) || !term.IsTerminal(int(output.Fd())) {
		return false
	}
	// On Windows console input and screen buffers have distinct handles.
	if runtime.GOOS == "windows" {
		return true
	}
	in, err := input.Stat()
	out, otherErr := output.Stat()
	return err == nil && otherErr == nil && os.SameFile(in, out)
}

func applyReview(ctx context.Context, plan *review.Plan, input io.Reader, output io.Writer) int {
	err := plan.Apply(func(preview string) bool {
		answer := "apply " + rand.Text()[:8]
		if _, err := fmt.Fprintf(output, "%sType %q within two minutes to replace only this file, or press Enter to cancel: ", preview, answer); err != nil {
			return false
		}
		reply, ok := readLiveReply(ctx, input)
		return ok && reply == answer
	})
	switch err {
	case nil:
		fmt.Fprintln(output, "Replaced one file. Agent permissions unchanged.")
		return 0
	case review.ErrDeclined:
		fmt.Fprintln(output, "fencectl:", err)
		return 11
	case review.ErrStale:
		fmt.Fprintln(output, "fencectl:", err)
		return 10
	default:
		fmt.Fprintln(output, "fencectl:", err)
		return 2
	}
}
