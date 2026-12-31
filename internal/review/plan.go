package review

import (
	"os"
	"path/filepath"
	"reflect"

	"github.com/pineandpeat/fencectl/internal/audit"
	"github.com/pineandpeat/fencectl/internal/fsutil"
	"github.com/pineandpeat/fencectl/internal/policy"
)

// Plan is private to one review invocation. Approval is never serialized.
type Plan struct {
	target, draft   snapshot
	cfg             *policy.Config
	ledgerPath, cwd string
	preview         string
	summary         Summary
}

func (p *Plan) Preview() string  { return p.preview }
func (p *Plan) Summary() Summary { return p.summary }

// Policy discovery is relative to the invocation directory. Refuse a
// subdirectory that would silently omit a containing project policy.
func atRoot(cwd string) bool {
	for dir := cwd; ; dir = filepath.Dir(dir) {
		for _, marker := range []string{".git", ".fencectl.yaml"} {
			_, err := os.Lstat(filepath.Join(dir, marker))
			if err == nil {
				if marker == ".git" || dir != cwd {
					return dir == cwd
				}
			} else if !os.IsNotExist(err) {
				return false
			}
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

// No audit side effect may alias either file. In particular a user may
// have configured an ordinary, non-hidden project file as the ledger.
func (p *Plan) reserved(path string) bool {
	st, err := os.Lstat(path)
	if err != nil {
		return !os.IsNotExist(err)
	}
	return !st.Mode().IsRegular() || os.SameFile(st, p.target.info) || os.SameFile(st, p.draft.info)
}

func capture(target, draft string) (*Plan, error) {
	if !localName(target) || !localName(draft) || policy.DefaultGlobalPolicyPath() == "" {
		return nil, ErrPath
	}
	cwd, err := os.Getwd()
	if err != nil || !atRoot(cwd) {
		return nil, ErrPath
	}
	cfg, _, err := policy.LoadEffectiveConfig("", "")
	if err != nil {
		return nil, ErrPolicy
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		return nil, ErrPolicy
	}
	for _, name := range []string{target, draft} {
		if !engine.ReviewEligible(name) || !engine.ReviewEligible(filepath.Join(cwd, name)) {
			return nil, ErrPolicy
		}
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return nil, ErrPath
	}
	defer root.Close()
	p := &Plan{cwd: cwd, cfg: cfg, ledgerPath: cfg.AuditLogPath}
	if p.ledgerPath == "" {
		p.ledgerPath = audit.DefaultPath()
	}
	if p.target, err = read(root, target); err != nil {
		return nil, err
	}
	if p.draft, err = read(root, draft); err != nil {
		return nil, err
	}
	if os.SameFile(p.target.info, p.draft.info) || p.reserved(p.ledgerPath) || p.reserved(p.ledgerPath+".lock") || p.reserved(cfg.LockFilePath) {
		return nil, ErrPath
	}
	return p, nil
}

// Prepare performs all content checks before making even a preview available.
func Prepare(target, draft string) (*Plan, error) {
	p, err := capture(filepath.FromSlash(target), filepath.FromSlash(draft))
	if err != nil {
		return nil, err
	}
	if !safeText(p.target.text) || !safeText(p.draft.text) {
		return nil, ErrContent
	}
	p.preview, p.summary, err = render(p.target, p.draft)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Plan) current() bool {
	n, err := capture(p.target.name, p.draft.name)
	return err == nil && n.cwd == p.cwd && n.ledgerPath == p.ledgerPath && reflect.DeepEqual(n.cfg, p.cfg) &&
		p.target.matches(n.target) && p.draft.matches(n.draft)
}

// Apply always obtains fresh consent for the exact preview. Verify and
// record approval before changing the target. Record completion separately
// so an interrupted operation cannot look like a successful write.
func (p *Plan) Apply(approve func(string) bool) error {
	if approve == nil || !approve(p.preview) {
		return ErrDeclined
	}
	if !p.current() {
		return ErrStale
	}
	ledger := audit.Open(p.ledgerPath)
	if _, err := ledger.Checkpoint(); err != nil {
		return ErrAudit
	}
	decision := policy.Decision{Action: policy.ActionConfirm}
	if _, err := ledger.Append("cli:review:approved", decision, 0, nil); err != nil {
		return ErrAudit
	}
	// Serialize competing reviews that use the same audit destination.
	// Append takes this lock itself, so release before recording the result.
	unlock, err := fsutil.LockFile(p.ledgerPath)
	if err != nil {
		return ErrAudit
	}
	err = p.replace()
	unlock()
	if err != nil {
		return err
	}
	exit := 0
	if _, err := ledger.Append("cli:review:applied", decision, 0, &exit); err != nil {
		return ErrIncomplete
	}
	return nil
}
