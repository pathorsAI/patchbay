// Thin wrapper around the `pb` CLI. Only metadata ever passes through this process:
// listing uses `pb key list --json` (no values), and copying is delegated to
// `pb key copy`, which writes the secret straight to the macOS pasteboard.
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { KeyMeta, normalizeKeys } from "./search";

const TIMEOUT_MS = 15_000;

export class PbNotFoundError extends Error {}

export function resolvePbPath(preference: string | undefined): string {
  const configured = preference?.trim();
  if (configured) {
    const expanded = configured.startsWith("~/") ? join(homedir(), configured.slice(2)) : configured;
    if (!existsSync(expanded)) {
      throw new PbNotFoundError(`pb not found at ${expanded}`);
    }
    return expanded;
  }
  const candidates = [join(homedir(), ".local", "bin", "pb"), "/opt/homebrew/bin/pb", "/usr/local/bin/pb"];
  const found = candidates.find((p) => existsSync(p));
  if (!found) {
    throw new PbNotFoundError(`pb not found in ${candidates.join(", ")}`);
  }
  return found;
}

function run(pbPath: string, args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(pbPath, args, { timeout: TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (error) {
        const detail = String(stderr ?? "").trim();
        const reason = error.killed ? `timed out after ${TIMEOUT_MS / 1000}s` : error.message;
        reject(new Error(detail || reason));
        return;
      }
      resolve(String(stdout ?? ""));
    });
  });
}

export async function listKeys(pbPath: string): Promise<KeyMeta[]> {
  const stdout = await run(pbPath, ["key", "list", "--json"]);
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new Error("Could not parse the output of pb key list --json");
  }
  return normalizeKeys(parsed);
}

/** Puts the secret on the clipboard via pb. The value never enters this process; stdout is only a confirmation line. */
export async function copyKey(pbPath: string, id: string, clearAfter: number): Promise<void> {
  await run(pbPath, ["key", "copy", id, "--clear-after", String(clearAfter)]);
}
