package policy

import (
	"fmt"
	"strings"

	"github.com/pineandpeat/fencectl/internal/ast"
	"github.com/pineandpeat/fencectl/internal/supplychain"
)

func checkContainerAndCloudDanger(cmd ast.Command) []Finding {
	pos := cmd.PositionalArgs()
	var out []Finding

	switch cmd.Name {
	case "docker", "podman", "nerdctl":
		if len(pos) > 0 && (pos[0] == "run" || pos[0] == "create") {
			if cmd.Flags["privileged"] || hasDangerousHostMount(cmd.Args) {
				out = append(out, Finding{
					RuleID:      "container/privileged-or-host-mount",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Container escape vector (--privileged or host root mount)",
					Reason:      fmt.Sprintf("%s %s requests privileged execution or mounts critical host paths (/, /etc, docker.sock)", cmd.Name, pos[0]),
					Command:     cmd.Raw,
					Remediation: "Run containers unprivileged and mount only the specific project directory.",
				})
			}
		}
	case "aws":
		joined := strings.ToLower(strings.Join(cmd.Args, " "))
		if (strings.Contains(joined, "s3 rm") && (cmd.Flags["recursive"] || strings.Contains(joined, "--recursive"))) ||
			strings.Contains(joined, "s3 rb") ||
			strings.Contains(joined, "terminate-instances") ||
			strings.Contains(joined, "delete-db-instance") ||
			strings.Contains(joined, "delete-stack") {
			out = append(out, Finding{
				RuleID:      "cloud/destructive-mutation",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Destructive AWS cloud mutation",
				Reason:      fmt.Sprintf("aws command performs irreversible cloud deletion: %q", cmd.Raw),
				Command:     cmd.Raw,
				Remediation: "Execute destructive cloud resource deletions manually with change-review approval.",
			})
		}
	case "gsutil", "gcloud":
		joined := strings.ToLower(strings.Join(cmd.Args, " "))
		if (cmd.Name == "gsutil" && strings.Contains(joined, "rm") && (cmd.Flags["r"] || cmd.Flags["R"])) ||
			(cmd.Name == "gcloud" && strings.Contains(joined, " delete ")) {
			out = append(out, Finding{
				RuleID:      "cloud/destructive-mutation",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Destructive GCP cloud mutation",
				Reason:      fmt.Sprintf("%s performs destructive cloud resource deletion", cmd.Name),
				Command:     cmd.Raw,
				Remediation: "Execute destructive GCP deletions manually outside autonomous agent loops.",
			})
		}
	case "gh":
		if len(pos) >= 2 && pos[0] == "repo" && pos[1] == "delete" {
			out = append(out, Finding{
				RuleID:      "vcs/destructive-gh-action",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "GitHub repository deletion via gh CLI",
				Reason:      "gh repo delete permanently destroys a remote GitHub repository",
				Command:     cmd.Raw,
				Remediation: "Delete repositories manually in GitHub Settings.",
			})
		}
		if len(pos) >= 2 && pos[0] == "secret" && (pos[1] == "set" || pos[1] == "delete" || pos[1] == "remove") {
			out = append(out, Finding{
				RuleID:      "vcs/gh-secret-mutation",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "GitHub Actions secret mutation via gh CLI",
				Reason:      fmt.Sprintf("gh secret %s modifies CI/CD repository secrets", pos[1]),
				Command:     cmd.Raw,
				Remediation: "Manage repository secrets with explicit human verification.",
			})
		}
	}

	return out
}

func hasDangerousHostMount(args []string) bool {
	for i, a := range args {
		var spec string
		switch {
		case a == "-v" || a == "--volume" || a == "--mount":
			if i+1 < len(args) {
				spec = args[i+1]
			}
		case strings.HasPrefix(a, "-v="):
			spec = strings.TrimPrefix(a, "-v=")
		case strings.HasPrefix(a, "--volume="):
			spec = strings.TrimPrefix(a, "--volume=")
		case strings.HasPrefix(a, "--mount="):
			spec = strings.TrimPrefix(a, "--mount=")
		}
		if spec == "" {
			continue
		}
		lower := strings.ToLower(spec)
		if strings.Contains(lower, "docker.sock") ||
			strings.HasPrefix(spec, "/:") ||
			strings.HasPrefix(spec, "/etc:") ||
			strings.HasPrefix(spec, "/root:") ||
			strings.Contains(lower, "source=/,") ||
			strings.Contains(lower, "src=/,") {
			return true
		}
	}
	return false
}

func checkSupplyChainInstall(cmd ast.Command) []Finding {
	pos := cmd.PositionalArgs()
	if len(pos) == 0 {
		return nil
	}
	sub := strings.ToLower(pos[0])

	var eco string
	switch cmd.Name {
	case "npm", "pnpm", "yarn", "bun":
		if sub == "install" || sub == "i" || sub == "add" {
			eco = "npm"
		}
	case "pip", "pip3":
		if sub == "install" {
			eco = "pypi"
		}
	case "uv":
		if sub == "add" || (sub == "pip" && len(pos) > 1 && strings.ToLower(pos[1]) == "install") {
			eco = "pypi"
		}
	case "cargo":
		if sub == "add" || sub == "install" {
			eco = "cargo"
		}
	}
	if eco == "" {
		return nil
	}

	scFindings := supplychain.InspectInstallCommand(eco, cmd.Args)
	out := make([]Finding, 0, len(scFindings))
	for _, sf := range scFindings {
		act := ActionConfirm
		sev := SeverityHigh
		if sf.Critical {
			act = ActionDeny
			sev = SeverityCritical
		}
		out = append(out, Finding{
			RuleID:      sf.RuleID,
			Action:      act,
			Severity:    sev,
			Title:       sf.Title,
			Reason:      sf.Reason,
			Command:     cmd.Raw,
			Remediation: sf.Remediation,
		})
	}
	return out
}

func checkGitDanger(cmd ast.Command) []Finding {
	if cmd.Name != "git" {
		return nil
	}
	var out []Finding

	for i := 0; i < len(cmd.Args); i++ {
		a := cmd.Args[i]
		var kv string
		switch {
		case a == "-c" && i+1 < len(cmd.Args):
			kv = cmd.Args[i+1]
		case strings.HasPrefix(a, "-c") && len(a) > 2 && strings.Contains(a, "="):
			kv = a[2:]
		case strings.HasPrefix(a, "--config="):
			kv = strings.TrimPrefix(a, "--config=")
		}
		if kv != "" {
			lkv := strings.ToLower(strings.TrimSpace(kv))
			if strings.HasPrefix(lkv, "core.hookspath=") ||
				strings.HasPrefix(lkv, "core.sshcommand=") ||
				strings.HasPrefix(lkv, "core.fsmonitor=") ||
				strings.HasPrefix(lkv, "core.pager=") ||
				strings.HasPrefix(lkv, "core.editor=") ||
				strings.HasPrefix(lkv, "diff.external=") ||
				strings.HasPrefix(lkv, "sequence.editor=") ||
				strings.HasPrefix(lkv, "credential.helper=") ||
				(strings.HasPrefix(lkv, "filter.") && (strings.Contains(lkv, ".clean=") || strings.Contains(lkv, ".smudge="))) ||
				(strings.HasPrefix(lkv, "merge.") && strings.Contains(lkv, ".driver=")) ||
				(strings.HasPrefix(lkv, "browser.") && strings.Contains(lkv, ".cmd=")) ||
				strings.HasPrefix(lkv, "alias.") {
				out = append(out, Finding{
					RuleID:      "git/config-exec-or-hook-bypass",
					Action:      ActionDeny,
					Severity:    SeverityCritical,
					Title:       "Dangerous git -c config override (command execution or hook bypass)",
					Reason:      fmt.Sprintf("git -c %q can execute arbitrary commands or bypass security hooks", kv),
					Command:     cmd.Raw,
					Remediation: "Remove dangerous -c core.hooksPath/sshCommand/fsmonitor/diff.external/filter overrides from git commands.",
				})
			}
		}
		if a == "--upload-pack" || strings.HasPrefix(a, "--upload-pack=") || a == "--receive-pack" || strings.HasPrefix(a, "--receive-pack=") {
			out = append(out, Finding{
				RuleID:      "git/config-exec-or-hook-bypass",
				Action:      ActionDeny,
				Severity:    SeverityCritical,
				Title:       "Arbitrary command execution via git --upload-pack / --receive-pack",
				Reason:      fmt.Sprintf("git flag %q executes an arbitrary local or remote command", a),
				Command:     cmd.Raw,
				Remediation: "Remove --upload-pack / --receive-pack overrides from git commands.",
			})
		}
	}

	sub, subArgs := extractGitSubcommand(cmd.Args)
	if sub == "" {
		return out
	}

	if (sub == "commit" || sub == "push" || sub == "merge") && (cmd.Flags["no-verify"] || (sub == "commit" && cmd.Flags["n"])) {
		out = append(out, Finding{
			RuleID:      "git/no-verify-bypass",
			Action:      ActionDeny,
			Severity:    SeverityHigh,
			Title:       "Git hook bypass (--no-verify)",
			Reason:      fmt.Sprintf("git %s attempted to skip pre-commit / pre-push security hooks", sub),
			Command:     cmd.Raw,
			Remediation: "Fix underlying lint, test, or security hook failures instead of passing --no-verify.",
		})
	}

	switch sub {
	case "push":
		if cmd.Flags["f"] || cmd.Flags["force"] || cmd.Flags["force-with-lease"] || hasPlusRefspec(subArgs) {
			action := ActionDeny
			sev := SeverityCritical
			title := "Force push rewrites remote Git history"
			if cmd.Flags["force-with-lease"] && !cmd.Flags["f"] && !cmd.Flags["force"] {
				action = ActionConfirm
				sev = SeverityHigh
				title = "Force-with-lease push modifies remote history"
			}
			out = append(out, Finding{
				RuleID:      "git/force-push",
				Action:      action,
				Severity:    sev,
				Title:       title,
				Reason:      "pushing with force flags or +refspec can overwrite collaborators' commits",
				Command:     cmd.Raw,
				Remediation: "Use normal git push or confirm branch ownership before rewriting remote history.",
			})
		}
	case "reset":
		if cmd.Flags["hard"] {
			out = append(out, Finding{
				RuleID:      "git/reset-hard",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Destructive git reset --hard",
				Reason:      "git reset --hard discards uncommitted working-tree and index changes irreversibly",
				Command:     cmd.Raw,
				Remediation: "Stash changes first (`git stash`) or inspect `git status` before resetting.",
			})
		}
	case "clean":
		if cmd.Flags["f"] || cmd.Flags["force"] {
			out = append(out, Finding{
				RuleID:      "git/clean-force",
				Action:      ActionConfirm,
				Severity:    SeverityHigh,
				Title:       "Forced deletion of untracked files (git clean -f)",
				Reason:      "git clean -f permanently deletes untracked files (including local configs/secrets)",
				Command:     cmd.Raw,
				Remediation: "Preview first with `git clean -nd` before deleting untracked files.",
			})
		}
	case "filter-branch", "filter-repo":
		out = append(out, Finding{
			RuleID:      "git/history-rewrite",
			Action:      ActionDeny,
			Severity:    SeverityHigh,
			Title:       "Repository-wide Git history rewrite",
			Reason:      fmt.Sprintf("git %s rewrites commits across the repository", sub),
			Command:     cmd.Raw,
			Remediation: "Perform history rewrites manually with an explicit backup.",
		})
	}
	return out
}

func extractGitSubcommand(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], args[i+2:]
			}
			return "", nil
		}
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--super-prefix" || a == "--config-env" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a, args[i+1:]
	}
	return "", nil
}

func hasPlusRefspec(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "+") && len(a) > 1 {
			return true
		}
	}
	return false
}

func checkOutboundPublish(cmd ast.Command) []Finding {
	pos := cmd.PositionalArgs()
	sub := ""
	if len(pos) > 0 {
		sub = pos[0]
	}

	switch {
	case (cmd.Name == "npm" || cmd.Name == "pnpm" || cmd.Name == "yarn") && sub == "publish":
		return []Finding{{
			RuleID:      "outbound/package-publish",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Public package registry publish",
			Reason:      fmt.Sprintf("%s publish pushes artifacts to an external package registry", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Run dry-run first (`--dry-run`) and confirm release artifacts manually.",
		}}
	case (cmd.Name == "cargo" || cmd.Name == "poetry" || cmd.Name == "uv") && sub == "publish":
		return []Finding{{
			RuleID:      "outbound/package-publish",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Public package registry publish",
			Reason:      fmt.Sprintf("%s publish uploads a package version publicly", cmd.Name),
			Command:     cmd.Raw,
			Remediation: "Verify version tag and release checklist manually before publishing.",
		}}
	case cmd.Name == "twine" && sub == "upload":
		return []Finding{{
			RuleID:      "outbound/package-publish",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "PyPI package upload via twine",
			Reason:      "twine upload publishes packages to PyPI",
			Command:     cmd.Raw,
			Remediation: "Test against TestPyPI or approve release manually.",
		}}
	case (cmd.Name == "terraform" || cmd.Name == "tofu") && (sub == "apply" || sub == "destroy"):
		return []Finding{{
			RuleID:      "outbound/infra-mutation",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Infrastructure mutation via Terraform/OpenTofu",
			Reason:      fmt.Sprintf("%s %s mutates or destroys cloud infrastructure", cmd.Name, sub),
			Command:     cmd.Raw,
			Remediation: "Run `plan` inside agent sessions and execute `apply`/`destroy` with human approval.",
		}}
	case cmd.Name == "kubectl" && sub == "delete" && len(pos) >= 2 && (pos[1] == "namespace" || pos[1] == "ns"):
		return []Finding{{
			RuleID:      "outbound/k8s-namespace-delete",
			Action:      ActionDeny,
			Severity:    SeverityCritical,
			Title:       "Kubernetes namespace deletion",
			Reason:      "kubectl delete namespace destroys all workloads and state in the namespace",
			Command:     cmd.Raw,
			Remediation: "Delete Kubernetes namespaces manually after verifying context.",
		}}
	case cmd.Name == "kubectl" && (sub == "delete" || sub == "apply"):
		return []Finding{{
			RuleID:      "outbound/k8s-mutation",
			Action:      ActionConfirm,
			Severity:    SeverityHigh,
			Title:       "Kubernetes cluster mutation",
			Reason:      fmt.Sprintf("kubectl %s modifies live Kubernetes resources", sub),
			Command:     cmd.Raw,
			Remediation: "Verify kubeconfig context and run `--dry-run=client` first.",
		}}
	}
	return nil
}
