/** Starts lowboxd when nothing is listening on its pipe. */
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { LowboxError, resolvePipe } from "@lowbox/client";
import type { Settings } from "./settings.ts";

/**
 * Task Scheduler starts a process that outlives this one, with the user's
 * ordinary token even when this one is elevated. Values arrive through the environment so none of
 * them is parsed as PowerShell. The task is removed once it has started; the
 * process stays.
 */
const LIMITED_TASK = `
$ErrorActionPreference = 'Stop'
$name = "lowbox-start-$PID"
$action = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument $env:LOWBOX_SPAWN_ARGS
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings | Out-Null
try {
  Start-ScheduledTask -TaskName $name
  for ($i = 0; $i -lt 50 -and (Get-ScheduledTask -TaskName $name).State -eq 'Queued'; $i++) { Start-Sleep -Milliseconds 100 }
} finally {
  Unregister-ScheduledTask -TaskName $name -Confirm:$false
}
`;

function run(file: string, args: string[], env?: NodeJS.ProcessEnv): Promise<string> {
  const { promise, resolve, reject } = Promise.withResolvers<string>();
  execFile(file, args, { windowsHide: true, env }, (error, stdout, stderr) =>
    error ? reject(new LowboxError(`${file} failed: ${String(stderr).trim() || error.message}`)) : resolve(String(stdout)),
  );
  return promise;
}

export function brokerPath(settings: Pick<Settings, "lowboxdPath">, env: NodeJS.ProcessEnv): string {
  if (settings.lowboxdPath) return settings.lowboxdPath;
  // Beside the network service, which refuses any other broker.
  const installed = path.join(env.ProgramFiles ?? "", "lowbox", "lowboxd.exe");
  return env.ProgramFiles && existsSync(installed)
    ? installed
    : path.join(env.LOCALAPPDATA ?? "", "lowbox", "bin", "lowboxd.exe");
}

/** Starts a broker that outlives this process and is never elevated. */
export async function spawnBroker(settings: Settings, env: NodeJS.ProcessEnv): Promise<void> {
  const executable = brokerPath(settings, env);
  if (!existsSync(executable)) {
    throw new LowboxError(`cannot start lowboxd: ${executable} does not exist; install it or set lowboxdPath`);
  }
  const pipe = await resolvePipe(settings.lowboxPipe || undefined);
  // Headless conhost: no window, and children still have a console to attach to.
  const args = ["--headless", executable, "--pipe", pipe].map((arg) => (/\s/.test(arg) ? `"${arg}"` : arg));
  await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", LIMITED_TASK], {
    ...env,
    LOWBOX_SPAWN_ARGS: args.join(" "),
  });
}
