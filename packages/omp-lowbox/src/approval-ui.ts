/** Forwards lowbox approval requests to the OMP UI using only `select`/`notify` (RPC-UI safe). */
import path from "node:path";
import {
  type ApprovalRequestEvent,
  type ApprovalResolvedEvent,
  type Decision,
  LowboxError,
  type Notification,
  NOTIFICATIONS,
  protectedRootName,
} from "@lowbox/client";
import type { LowboxClientLike } from "./types.ts";
import type { Settings } from "./settings.ts";

export interface ApprovalUiContext {
  hasUI: boolean;
  ui: {
    select(
      title: string,
      options: Array<{ label: string; description?: string }>,
      dialog?: { signal?: AbortSignal },
    ): Promise<string | undefined>;
    notify(message: string, type?: "info" | "warning" | "error"): void;
  };
}

export interface ApprovalControllerOptions {
  getClient(): LowboxClientLike | undefined;
  getSandboxId(): string | undefined;
  getContext(): ApprovalUiContext | undefined;
  settings(): Pick<Settings, "approvalMode">;
}

interface Option {
  label: string;
  description: string;
  decision: Decision;
  widenTo?: string;
}

function options(event: ApprovalRequestEvent): Option[] {
  if (event.summary) {
    return [
      { label: "Allow all for session", description: "Allow every listed request until the sandbox ends", decision: "allow_session" },
      { label: "Deny all", description: "Deny every listed request", decision: "deny" },
    ];
  }
  const list: Option[] = [
    { label: "Allow once", description: "Only this access", decision: "allow_once" },
    { label: "Allow for session", description: "Until the sandbox ends", decision: "allow_session" },
    { label: "Allow always", description: "Persist a grant for this profile", decision: "allow_always" },
  ];
  if (event.kind === "file") {
    const parent = path.win32.dirname(event.target);
    if (parent !== event.target && parent !== "." && !protectedRootName(parent)) {
      list.push({
        label: "Allow parent folder (always)",
        description: `Persist a grant for ${parent}\\**`,
        decision: "allow_always",
        widenTo: `${parent.replaceAll("\\", "/")}/**`,
      });
    }
  }
  list.push(
    { label: "Deny", description: "Refuse this access", decision: "deny" },
    { label: "Deny for session", description: "Refuse without asking again", decision: "deny_session" },
  );
  return list;
}

function title(event: ApprovalRequestEvent): string {
  return [
    "Lowbox approval required",
    `Sandbox: ${event.sandbox_id}`,
    `Process: ${event.image} (pid ${event.pid})`,
    event.summary
      ? `Lowbox summary: ${event.count ?? 0} pending ${event.kind} ${event.access} requests`
      : `Access: ${event.kind} ${event.access}`,
    `Target: ${event.target}`,
    `Expires: ${event.deadline}`,
  ].join("\n");
}

const isResolved = (error: unknown) =>
  error instanceof LowboxError && (error.code === -32001 || /unknown or already resolved/.test(error.message));

export function createApprovalController(deps: ApprovalControllerOptions) {
  const queue = new Map<string, ApprovalRequestEvent>();
  const seen = new Set<string>();
  const resolved = new Set<string>();
  let current: { id: string; abort: AbortController } | undefined;
  let pumping: Promise<void> | undefined;

  const enqueue = (event: ApprovalRequestEvent) => {
    if (event.sandbox_id !== deps.getSandboxId() || seen.has(event.request_id)) return;
    seen.add(event.request_id);
    queue.set(event.request_id, event);
  };

  async function respond(ctx: ApprovalUiContext | undefined, id: string, decision: Decision, widenTo?: string) {
    const client = deps.getClient();
    if (!client) return;
    try {
      try {
        await client.approvalRespond({ request_id: id, decision, ...(widenTo ? { widen_to: widenTo } : {}) });
      } catch (error) {
        if (!widenTo || isResolved(error)) throw error;
        ctx?.ui.notify(`lowbox refused the wider grant: ${String(error)}`, "warning");
        await client.approvalRespond({ request_id: id, decision });
      }
    } catch (error) {
      if (!isResolved(error)) ctx?.ui.notify(`lowbox approval failed: ${String(error)}`, "error");
    }
  }

  async function prompt(ctx: ApprovalUiContext, event: ApprovalRequestEvent) {
    const abort = new AbortController();
    current = { id: event.request_id, abort };
    const choices = options(event);
    let choice: string | undefined;
    // Not the dialog's own `timeout`: when that runs out, omp picks the highlighted
    // option, so an unanswered request would be allowed. An abort picks nothing.
    let expired = false;
    const timer = setTimeout(
      () => {
        expired = true;
        abort.abort();
      },
      Math.max(0, Date.parse(event.deadline) - Date.now()),
    );
    try {
      choice = await ctx.ui.select(
        title(event),
        choices.map(({ label, description }) => ({ label, description })),
        { signal: abort.signal },
      );
    } finally {
      clearTimeout(timer);
      current = undefined;
    }
    // Resolved elsewhere (another approver, broker timeout, shutdown): nothing to answer.
    if (abort.signal.aborted && !expired) return;
    const picked = expired ? undefined : choices.find((option) => option.label === choice);
    await respond(ctx, event.request_id, picked?.decision ?? "deny", picked?.widenTo);
  }

  async function drain() {
    for (;;) {
      const next = queue.values().next().value;
      if (!next) return;
      const mode = deps.settings().approvalMode;
      if (mode === "external") return;
      const ctx = deps.getContext();
      if (mode === "prompt" && !ctx) return;
      queue.delete(next.request_id);
      if (resolved.has(next.request_id)) continue;
      if (mode === "deny") {
        await respond(ctx, next.request_id, "deny");
      } else if (!ctx!.hasUI) {
        ctx!.ui.notify("lowbox approval denied (no interactive UI)", "warning");
        await respond(ctx, next.request_id, "deny");
      } else {
        await prompt(ctx!, next).catch((error: Error) => {
          ctx!.ui.notify(`lowbox approval prompt failed: ${error.message}`, "error");
          return respond(ctx, next.request_id, "deny");
        });
      }
    }
  }

  /** Single-flight; callers may await it in tests. */
  function pump(): Promise<void> {
    pumping ??= drain().finally(() => {
      pumping = undefined;
    });
    return pumping;
  }

  return {
    pump,
    handleNotification(n: Notification): void {
      if (n.method === NOTIFICATIONS.approvalRequest) {
        enqueue(n.params as ApprovalRequestEvent);
        void pump();
      } else if (n.method === NOTIFICATIONS.approvalResolved) {
        const { request_id } = n.params as ApprovalResolvedEvent;
        resolved.add(request_id);
        queue.delete(request_id);
        if (current?.id === request_id) current.abort.abort();
      }
    },
    async syncPending(): Promise<void> {
      const client = deps.getClient();
      const sandboxId = deps.getSandboxId();
      if (!client || !sandboxId) return;
      for (const event of (await client.approvalList(sandboxId)).requests) enqueue(event);
      void pump();
    },
    dispose(): void {
      queue.clear();
      seen.clear();
      resolved.clear();
      current?.abort.abort();
    },
  };
}
