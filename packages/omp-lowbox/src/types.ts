import type { LowboxClient } from "@lowbox/client";

/** The part of `LowboxClient` the plugin uses; tests substitute a fake. */
export type LowboxClientLike = Pick<
  LowboxClient,
  | "closed"
  | "close"
  | "onNotification"
  | "sandboxCreate"
  | "sandboxDestroy"
  | "sandboxList"
  | "runExec"
  | "spawnExec"
  | "grantList"
  | "approvalList"
  | "approvalRespond"
  | "desktopScreenshot"
  | "desktopInput"
>;
