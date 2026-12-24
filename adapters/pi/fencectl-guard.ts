import { execFileSync } from "node:child_process";

interface ToolCallEvent {
  toolName: string;
  input: Record<string, unknown>;
}

interface ExtensionContext {
  ui?: { notify?: (message: string, level?: string) => void };
}

interface ExtensionAPI {
  on: (
    event: "tool_call",
    handler: (
      event: ToolCallEvent,
      ctx: ExtensionContext,
    ) => Promise<{ block?: boolean; reason?: string; terminate?: boolean } | void>,
  ) => void;
}

/**
 * Pi (`pi-coding-agent`) thin security extension.
 * Delegates every `tool_call` event to the single-binary Go core `fencectl hook pi`.
 * Install automatically via `fencectl install pi` or copy to `~/.pi/agent/extensions/fencectl-guard.ts`.
 */
export default function fencectlGuard(pi: ExtensionAPI) {
  pi.on("tool_call", async (event, ctx) => {
    try {
      const stdout = execFileSync("fencectl", ["hook", "pi"], {
        input: JSON.stringify({ toolName: event.toolName, input: event.input }),
        encoding: "utf8",
        timeout: 5000,
      });
      const res = JSON.parse(stdout) as { block?: boolean; reason?: string; terminate?: boolean };
      if (res.block) {
        ctx.ui?.notify?.(res.reason ?? "Blocked by fencectl", "error");
        return {
          block: true,
          reason: res.reason ?? "Blocked by fencectl",
          terminate: Boolean(res.terminate),
        };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      ctx.ui?.notify?.("fencectl fail-closed block: " + msg, "error");
      return { block: true, reason: "fencectl fail-closed error: " + msg, terminate: false };
    }
  });
}
