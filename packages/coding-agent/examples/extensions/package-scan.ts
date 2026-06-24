/**
 * Package Malware Scanner Extension
 *
 * Scans freshly installed/updated pi packages with clamav (or any configured
 * scanner) before they are loaded, and blocks the install on a positive
 * detection. Demonstrates the `package_install` event.
 *
 * Place in `~/.pi/agent/extensions/` (global) so it loads before package
 * resolution and can gate both `pi install`/`pi update` and startup auto-install.
 *
 * Requires clamav installed and a virus database available. To scan with a
 * custom database or daemon, change `scannerCommand` below (e.g.
 * `["clamdscan", "--fdpass"]`). clamscan exit codes: 0 clean, 1 virus found,
 * 2 scan error.
 *
 * Behavior on scanner errors / a missing scanner is controlled by `failClosed`
 * below: set it to `false` to log and allow the install through (fail-open), or
 * `true` to block the install (fail-closed). A positive detection (exit 1)
 * always blocks regardless of this setting.
 */

import { spawn } from "node:child_process";
import { rmSync } from "node:fs";
import type { ExtensionAPI, PackageInstallEvent } from "@earendil-works/pi-coding-agent";

const scannerCommand = ["clamscan", "--infected", "--suppress-ok-results"];
const failClosed = false;

function runScanner(dir: string): Promise<number> {
	return new Promise((resolve, reject) => {
		const child = spawn(scannerCommand[0], [...scannerCommand.slice(1), dir], { stdio: "inherit" });
		child.once("error", reject);
		child.on("exit", (code, signal) => {
			if (code !== null) resolve(code);
			else reject(new Error(`${scannerCommand[0]} terminated by signal ${signal ?? "unknown"}`));
		});
	});
}

export default function (pi: ExtensionAPI) {
	pi.on("package_install", async (event: PackageInstallEvent, ctx) => {
		let exitCode: number;
		try {
			exitCode = await runScanner(event.path);
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			if (failClosed) {
				return { block: true, reason: `Scanner unavailable for ${event.source}: ${message}` };
			}
			ctx.ui.notify(`Package scan skipped (${event.source}): ${message}`, "warning");
			return;
		}

		if (exitCode === 0) return;

		if (exitCode === 1) {
			// pi removes the installed files when the install is blocked, but clean up
			// defensively in case the scanner wrote quarantine artifacts alongside.
			rmSync(event.path, { recursive: true, force: true });
			return { block: true, reason: `Scanner flagged ${event.source} as infected` };
		}

		// exitCode === 2 or other: scan error.
		if (failClosed) {
			return { block: true, reason: `Scanner error for ${event.source} (exit ${exitCode})` };
		}
		ctx.ui.notify(`Package scan error (${event.source}, exit ${exitCode}); proceeding`, "warning");
	});
}
