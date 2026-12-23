/** Wire types for the lowboxd JSON-RPC pipe; mirrors `crates/lowbox-proto/src/rpc.rs`. */

export const METHODS = {
  hello: "hello",
  sandboxCreate: "sandbox.create",
  sandboxDestroy: "sandbox.destroy",
  sandboxList: "sandbox.list",
  execStart: "exec.start",
  execWrite: "exec.write",
  execCloseStdin: "exec.close_stdin",
  execResize: "exec.resize",
  execKill: "exec.kill",
  execWait: "exec.wait",
  grantList: "grant.list",
  grantAdd: "grant.add",
  grantRevoke: "grant.revoke",
  approvalList: "approval.list",
  approvalRespond: "approval.respond",
  desktopScreenshot: "desktop.screenshot",
  desktopInput: "desktop.input",
} as const;

export const NOTIFICATIONS = {
  execOutput: "exec.output",
  execExit: "exec.exit",
  approvalRequest: "approval.request",
  approvalResolved: "approval.resolved",
  accessDenied: "access.denied",
  sandboxEvent: "sandbox.event",
} as const;

export interface HelloResult {
  server_version: string;
  features: string[];
  granted: string[];
}

export interface SandboxCreateParams {
  profile?: string;
  policy?: string;
  workspace?: string;
  name?: string;
  host?: string;
}

export interface SandboxCreateResult {
  sandbox_id: string;
  container_sid: string;
  home: string;
}

export interface SandboxDestroyParams {
  sandbox_id: string;
  keep_home?: boolean;
}

export interface SandboxInfo {
  sandbox_id: string;
  name: string;
  profile: string;
  tier: string;
  host: string;
  state: string;
  workspace: string;
  container_sid: string;
  home: string;
  exec_count: number;
}

export interface PtySpec {
  cols: number;
  rows: number;
}

export interface ExecStartParams {
  sandbox_id: string;
  argv?: string[];
  command_line?: string;
  cwd?: string;
  env?: Record<string, string>;
  stdin?: "pipe" | "null";
  pty?: PtySpec;
  timeout_ms?: number;
  tag?: string;
  learn?: boolean;
}

export interface ExecStartResult {
  exec_id: string;
  pid: number;
}

export interface ExecWriteParams {
  exec_id: string;
  /** base64 */
  data: string;
}

export interface ExecCloseStdinParams {
  exec_id: string;
}

export interface ExecResizeParams {
  exec_id: string;
  cols: number;
  rows: number;
}

export interface ExecKillParams {
  exec_id: string;
  tree?: boolean;
}

export interface ExecWaitParams {
  exec_id: string;
  timeout_ms?: number;
}

export interface ExecExit {
  exec_id: string;
  code: number;
  /** exited | timeout | killed | job_limit */
  reason: string;
  cpu_ms: number;
  peak_mem_mb: number;
}

export interface Grant {
  grant_id: string;
  kind: string;
  target: string;
  access: string;
  scope: string;
  created_at?: string;
  created_by?: string;
}

export interface GrantListResult {
  session: Grant[];
  always: Grant[];
}

export interface GrantAddParams {
  sandbox_id: string;
  kind: string;
  target: string;
  access: string;
  scope: "session" | "always";
}

export interface GrantAddResult {
  grant_id: string;
}

export interface GrantRevokeParams {
  grant_id: string;
}

export type Decision = "deny" | "deny_session" | "allow_once" | "allow_session" | "allow_always";

export interface ApprovalRequestEvent {
  request_id: string;
  sandbox_id: string;
  exec_id?: string;
  pid: number;
  image: string;
  /** file | registry | network */
  kind: string;
  target: string;
  /** read | write | connect */
  access: string;
  /** RFC3339 UTC */
  deadline: string;
  summary?: boolean;
  count?: number;
}

export interface ApprovalListResult {
  requests: ApprovalRequestEvent[];
}

export interface ApprovalRespondParams {
  request_id: string;
  decision: Decision;
  widen_to?: string;
}

export interface ApprovalResolvedEvent {
  request_id: string;
  decision: string;
  by: string;
}

export interface DesktopWindow {
  title: string;
  x: number;
  y: number;
  width: number;
  height: number;
  focused: boolean;
  /** Graphics API of the frames captured from this window, if any. */
  gpu?: "opengl" | "d3d9" | "d3d11" | "d3d12" | "vulkan";
}

/** `composed` draws captured GPU frames over what windows paint through GDI. */
export type ScreenshotSource = "composed" | "gdi" | "gpu";

export interface DesktopScreenshot {
  /** base64 PNG of the whole session screen */
  data: string;
  width: number;
  height: number;
  /** Visible windows of the sandbox. */
  windows: DesktopWindow[];
  /** Advice about what is on screen, for whoever reads the picture. */
  notes?: string[];
}

export interface DesktopInputParams {
  sandbox_id: string;
  action: "move" | "click" | "double_click" | "drag" | "scroll" | "type" | "key";
  x?: number;
  y?: number;
  to_x?: number;
  to_y?: number;
  button?: "left" | "right" | "middle";
  /** Wheel notches; positive scrolls up. */
  delta?: number;
  text?: string;
  /** Chord such as `ctrl+s`. */
  keys?: string;
}

export interface ExecOutputEvent {
  exec_id: string;
  stream: "stdout" | "stderr" | "pty";
  /** base64 */
  data: string;
  seq: number;
}

export interface ExecExitEvent extends ExecExit {}

export interface AccessDeniedEvent {
  request_id: string;
  sandbox_id: string;
  exec_id?: string;
  pid: number;
  image: string;
  kind: string;
  target: string;
  access: string;
  reason: string;
  rule?: string;
}

export interface SandboxEvent {
  sandbox_id: string;
  kind: string;
  [key: string]: unknown;
}

export interface Notification {
  jsonrpc: "2.0";
  method: string;
  params: unknown;
}
