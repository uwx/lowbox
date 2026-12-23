import { describe, expect, test } from "bun:test";
import { buildProfile, renderProfileSummary, validateProfile } from "../src/index.ts";

const env = {
  SystemRoot: "C:\\Windows",
  ProgramFiles: "C:\\Program Files",
  "ProgramFiles(x86)": "C:\\Program Files (x86)",
  USERPROFILE: "C:\\Users\\me",
};
const workspace = "C:\\ws";

describe("buildProfile", () => {
  test("defaults confine writes to the sandbox home and workspace", () => {
    const profile = buildProfile({ workspace, workspaceAccess: "read-write" }, env);
    expect(profile.filesystem.read).toEqual(["${WORKSPACE}/**"]);
    expect(profile.filesystem.write).toEqual(["${SANDBOX_HOME}/**", "${WORKSPACE}/**"]);
    expect(profile.network).toMatchObject({ mode: "none", on_unknown: "prompt" });
    expect(profile.host.kind).toBe("local");
    expect(profile.ui.desktop).toBe("private");
  });

  test("read-only never writes the workspace and rejects write roots inside it", () => {
    const profile = buildProfile({ workspace, workspaceAccess: "read-only" }, env);
    expect(profile.filesystem.write).toEqual(["${SANDBOX_HOME}/**"]);
    expect(() => buildProfile({ workspace, workspaceAccess: "read-only", write: ["C:/WS/out/**"] }, env)).toThrow(
      "inside the read-only workspace",
    );
    profile.filesystem.write.push("${WORKSPACE}/target/**");
    expect(validateProfile(profile, { workspace, env })[0]).toContain("inside the read-only workspace");
  });

  test("ownSession moves a local host to an MXC session on that session's desktop", () => {
    const own = buildProfile({ workspace, workspaceAccess: "read-only", ownSession: true }, env);
    expect([own.host.kind, own.ui.desktop]).toEqual(["mxc-session", "inherit"]);
    const wsb = buildProfile(
      { workspace, workspaceAccess: "read-only", ownSession: true, host: "windows-sandbox", desktop: "inherit" },
      env,
    );
    expect([wsb.host.kind, wsb.ui.desktop]).toEqual(["windows-sandbox", "inherit"]);
  });

  test("validation refuses protected roots, hive roots and bad network entries", () => {
    const profile = buildProfile(
      {
        workspace,
        workspaceAccess: "read-only",
        read: ["C:/**", "${USERPROFILE}/**", "C:/Program Files/Git/**"],
        registry: { read: ["HKLM\\**", "HKCU\\Software\\X", "HKXX\\y"] },
        network: { allow: ["example.com"] },
      },
      env,
    );
    const errors = validateProfile(profile, { workspace, env }).join("\n");
    expect(errors).toContain("drive root");
    expect(errors).toContain("%USERPROFILE%");
    expect(errors).not.toContain("Program Files/Git");
    expect(errors).toContain('"HKLM\\**" targets a protected hive root');
    expect(errors).toContain('"HKXX\\y" must start with');
    expect(errors).toContain("must be host:port");
    expect(errors).not.toContain("Software");
  });

  test("summary shows access, roots, host and unresolved sandbox home", () => {
    const profile = buildProfile(
      { workspace, workspaceAccess: "read-only", host: "windows-container", isolation: "hyperv", read: ["D:/sdk/**"] },
      env,
    );
    const summary = renderProfileSummary(profile, { workspace, env, tools: ["git"], shell: "cmd" }).join("\n");
    expect(summary).toContain("Host: windows-container, isolation hyperv");
    expect(summary).toContain("C:\\ws (read-only)");
    expect(summary).toContain("Read roots: C:/ws/**, D:/sdk/**");
    expect(summary).toContain("Write roots: <sandbox home>/**");
    expect(summary).toContain("Tool presets: git");
    expect(summary).toContain("Shell: cmd");
  });
});
