/**
 * Sets up `lowbox-priv`, the SYSTEM service behind `filtered` networking. It only
 * serves the `lowboxd.exe` in its own folder, which must be writable by
 * administrators alone, so the broker has to run from there too.
 */
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { LowboxError } from "@lowbox/client";

const win = path.win32;
const PROGRAMS = ["lowboxd.exe", "lowbox_hook.dll", "lowbox-priv.exe", "lowbox-setup.exe", "lowbox.exe"];

export interface NetworkServiceState {
  /** Folder of the installed service. */
  directory?: string;
  running: boolean;
  /** Executables of the brokers in this session; empty when it cannot be read. */
  brokers: string[];
}

export interface NetworkServicePlan {
  install: boolean;
  start: boolean;
  /** Stop running brokers, which the service would refuse. */
  restart: boolean;
}

export interface NetworkService {
  query(): Promise<NetworkServiceState>;
  /** `source` is the folder programs are installed from. */
  apply(plan: NetworkServicePlan, source: string): Promise<void>;
}

const same = (a: string, b: string) => win.normalize(a).toLowerCase() === win.normalize(b).toLowerCase();

/** What must change before a filtered sandbox can start; undefined if nothing. */
export function planNetworkService(state: NetworkServiceState): NetworkServicePlan | undefined {
  const { directory } = state;
  const plan = {
    install: !directory,
    start: !!directory && !state.running,
    restart: directory ? state.brokers.some((file) => !same(win.dirname(file), directory)) : state.brokers.length > 0,
  };
  return plan.install || plan.start || plan.restart ? plan : undefined;
}

export function describePlan(plan: NetworkServicePlan): { title: string; message: string } {
  const lines = ['Network mode "filtered" needs the lowbox-priv service, which sets Windows network filters.'];
  if (plan.install) {
    lines.push(
      "It is not installed. lowbox will be copied to Program Files\\lowbox and the service registered there. " +
        "It runs as SYSTEM and starts with Windows.",
    );
  } else if (plan.start) lines.push("It is installed but not running.");
  if (plan.install || plan.start) lines.push("Windows will ask for administrator approval.");
  if (plan.restart) {
    lines.push("lowboxd must restart from the service's folder. This closes every open sandbox, including those of other omp sessions.");
  }
  const title = plan.install
    ? "Install the lowbox network service?"
    : plan.start
      ? "Start the lowbox network service?"
      : "Restart lowboxd for network filtering?";
  return { title, message: lines.join("\n") };
}

/** PowerShell also ends a string at typographic single quotes. */
const quote = (value: string) => `'${value.replace(/['\u2018-\u201b]/g, "$&$&")}'`;

const STOP_BROKERS = `
$session = (Get-Process -Id $PID).SessionId
$brokers = @(Get-Process lowboxd -ErrorAction SilentlyContinue | Where-Object SessionId -eq $session)
if ($brokers) { $brokers | Stop-Process -Force; $brokers | Wait-Process -Timeout 10 }`;

/** Exit codes: 10 stopping lowboxd or copying, 11 registering, 12 starting. */
export function elevatedScript(plan: NetworkServicePlan, source: string): string {
  const parts = ["$ErrorActionPreference = 'Stop'", `try {${plan.restart ? STOP_BROKERS : ""}`];
  if (plan.install) {
    // Program Files is looked up here: the caller's environment could name any folder.
    parts.push(`$source = ${quote(source)}
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'lowbox'
New-Item -ItemType Directory -Force $dir | Out-Null
if ($source.TrimEnd('\\') -ne $dir) {
  foreach ($name in ${PROGRAMS.map(quote).join(", ")}) { Copy-Item -LiteralPath (Join-Path $source $name) -Destination $dir -Force }
}`);
  }
  parts.push("} catch { exit 10 }");
  if (plan.install) parts.push(`& (Join-Path $dir 'lowbox-setup.exe') install\nif ($LASTEXITCODE -ne 0) { exit 11 }`);
  if (plan.start) parts.push("try { Start-Service lowbox-priv } catch { exit 12 }");
  return parts.join("\n");
}

const FAILURES: Record<number, string> = {
  10: "could not stop lowboxd or copy the programs",
  11: "lowbox-setup could not register the service",
  12: "Windows could not start the service",
};

const ELEVATE = `
try {
  $process = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-NonInteractive', '-EncodedCommand', $env:LOWBOX_ELEVATED
} catch { exit 5 }
exit $process.ExitCode`;

// Not Win32_Service: that WMI class can hang for minutes.
const QUERY = `
$service = Get-Service lowbox-priv -ErrorAction SilentlyContinue
$path = if ($service) { (Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\lowbox-priv).ImagePath }
$session = (Get-Process -Id $PID).SessionId
$brokers = @(Get-Process lowboxd -ErrorAction SilentlyContinue | Where-Object SessionId -eq $session | ForEach-Object { [string]$_.Path })
ConvertTo-Json -Compress @{ path = [string]$path; running = [string]$service.Status -eq 'Running'; brokers = $brokers }`;
const QUERY_TIMEOUT_MS = 20_000;

function powershell(script: string, env: NodeJS.ProcessEnv = process.env, timeout = 0): Promise<{ code: number; stdout: string; stderr: string }> {
  const { promise, resolve } = Promise.withResolvers<{ code: number; stdout: string; stderr: string }>();
  execFile(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    { windowsHide: true, env, timeout },
    (error, stdout, stderr) =>
      resolve({ code: error ? (typeof error.code === "number" ? error.code : 1) : 0, stdout: String(stdout), stderr: String(stderr) }),
  );
  return promise;
}

export const networkService: NetworkService = {
  async query() {
    const { code, stdout, stderr } = await powershell(QUERY, process.env, QUERY_TIMEOUT_MS);
    if (code) throw new LowboxError(`cannot query the lowbox-priv service: ${stderr.trim() || "PowerShell did not answer"}`);
    const state = JSON.parse(stdout) as { path: string; running: boolean; brokers: string[] };
    const executable = /^"([^"]+)"|^(\S.*?\.exe)/i.exec(state.path)?.slice(1).find(Boolean);
    return { ...(executable ? { directory: win.dirname(executable) } : {}), running: state.running, brokers: state.brokers };
  },

  async apply(plan, source) {
    if (plan.install) {
      const missing = PROGRAMS.filter((name) => !existsSync(win.join(source, name)));
      if (missing.length) throw new LowboxError(`cannot install lowbox-priv: ${source} lacks ${missing.join(", ")}`);
    }
    if (plan.install || plan.start) {
      const encoded = Buffer.from(elevatedScript(plan, source), "utf16le").toString("base64");
      const { code } = await powershell(ELEVATE, { ...process.env, LOWBOX_ELEVATED: encoded });
      if (code === 5) throw new LowboxError("administrator approval was declined; lowbox-priv was not started");
      if (code) throw new LowboxError(`setting up lowbox-priv failed: ${FAILURES[code] ?? `exit code ${code}`}`);
    } else if (plan.restart) {
      const { code, stderr } = await powershell(`$ErrorActionPreference = 'Stop'${STOP_BROKERS}`);
      if (code) throw new LowboxError(`cannot stop lowboxd: ${stderr.trim()}`);
    }
  },
};
