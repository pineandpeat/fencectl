# Try a policy before installing a hook

Use a disposable checkout with the CLI on PATH. Run these commands from the repository root. Read the [sample policy](fencectl.yaml) before selecting it explicitly.

```sh
fencectl policy validate --config examples/fencectl.yaml
fencectl policy test --config examples/fencectl.yaml examples/fencectl.tests.yaml
```

The [test inputs](fencectl.tests.yaml) include command strings and native tool arguments. The test runner compares decisions with their expected values. It does not execute the commands in the YAML. Do not paste individual samples into a shell.

## Review a change without writing

The [read-only policy](readonly.yaml) limits recognized writes and network commands. Use the paired [test cases](readonly.tests.yaml) to compare a repository inspection with a request to create a file.

```sh
fencectl policy validate --config examples/readonly.yaml
fencectl policy test --config examples/readonly.yaml examples/readonly.tests.yaml
```

The first case should allow `git status`. The second should deny `touch notes.md` under `role/readonly-write-blocked`. These are policy checks. A host must deliver a matching event and respect the answer to stop a real action.

To use the role in a new test project, place the reviewed YAML in `.fencectl.yaml` at its root. If a policy already exists, review and merge the changes. Keep a copy of the prior settings. Run `fencectl policy validate` from the directory the client uses. A discovered project file can tighten restrictions only.

For a live test, first establish the [positive control](../docs/GUIDE.md#start-with-a-disposable-project) in a project that permits an ordinary write. Then apply the role separately and repeat the same operation. Restore the original policy and confirm the baseline behavior returns.
