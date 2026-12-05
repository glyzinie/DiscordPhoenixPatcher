import { spawn } from "node:child_process";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CODESIGN = "/usr/bin/codesign";

const allowedEntitlementPrefixes = [
    "com.apple.security.automation.",
    "com.apple.security.cs.",
    "com.apple.security.device.",
    "com.apple.security.files.",
    "com.apple.security.network.",
    "com.apple.security.personal-information."
];

const allowedExactEntitlements = new Set(["com.apple.security.print"]);

function isAllowedEntitlement(key: string) {
    return allowedExactEntitlements.has(key) || allowedEntitlementPrefixes.some(prefix => key.startsWith(prefix));
}

function decodeXml(value: string) {
    return value
        .replaceAll("&lt;", "<")
        .replaceAll("&gt;", ">")
        .replaceAll("&quot;", '"')
        .replaceAll("&apos;", "'")
        .replaceAll("&amp;", "&");
}

function encodeXml(value: string) {
    return value
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&apos;");
}

function runCommand(command: string, args: string[]) {
    return new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
        const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"] });
        let stdout = "";
        let stderr = "";
        child.stdout.setEncoding("utf8");
        child.stderr.setEncoding("utf8");
        child.stdout.on("data", chunk => {
            stdout += chunk;
        });
        child.stderr.on("data", chunk => {
            stderr += chunk;
        });
        child.on("error", reject);
        child.on("close", code => {
            if (code === 0) {
                resolve({ stdout, stderr });
            } else {
                const detail = stderr.trim() || stdout.trim() || `exit code ${code}`;
                reject(new Error(`${command} ${args.join(" ")} failed: ${detail}`));
            }
        });
    });
}

export function extractSafeEntitlements(xml: string) {
    const entitlements = new Map<string, boolean>();
    const tagPattern = /<(\/?)([A-Za-z0-9_-]+)([^>]*?)(\/?)>/g;
    let dictDepth = 0;
    let arrayDepth = 0;
    let pendingKey: string | undefined;

    for (let match = tagPattern.exec(xml); match !== null; match = tagPattern.exec(xml)) {
        const closing = match[1] === "/";
        const name = match[2];
        const selfClosing = match[4] === "/";
        const topLevel = dictDepth === 1 && arrayDepth === 0;

        if (!closing && topLevel && name === "key" && !selfClosing) {
            const closeIndex = xml.indexOf("</key>", tagPattern.lastIndex);
            if (closeIndex < 0) {
                break;
            }
            pendingKey = decodeXml(xml.slice(tagPattern.lastIndex, closeIndex));
            tagPattern.lastIndex = closeIndex + "</key>".length;
            continue;
        }

        if (!closing && topLevel && (name === "true" || name === "false")) {
            if (pendingKey !== undefined && isAllowedEntitlement(pendingKey)) {
                entitlements.set(pendingKey, name === "true");
            }
            pendingKey = undefined;
        } else if (!closing && topLevel && name !== "plist") {
            pendingKey = undefined;
        }

        if (name === "dict" && !selfClosing) {
            dictDepth += closing ? -1 : 1;
        } else if (name === "array" && !selfClosing) {
            arrayDepth += closing ? -1 : 1;
        }
    }

    // Ad-hoc signing clears Discord's Team ID, so Hardened Runtime needs this to load bundled dylibs.
    entitlements.set("com.apple.security.cs.disable-library-validation", true);
    return entitlements;
}

export function formatEntitlementsPlist(entitlements: Map<string, boolean>) {
    const entries = [...entitlements.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, value]) => `\t<key>${encodeXml(key)}</key>\n\t<${value ? "true" : "false"}/>`)
        .join("\n");

    return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
${entries}
</dict>
</plist>
`;
}

export async function resignMacApp(appPath: string) {
    let stdout = "";
    try {
        ({ stdout } = await runCommand(CODESIGN, ["-d", "--entitlements", "-", "--xml", appPath]));
    } catch (error) {
        if (!(error instanceof Error) || !error.message.includes("code object is not signed at all")) {
            throw error;
        }
    }
    const entitlements = extractSafeEntitlements(stdout);
    const tempDirectory = await mkdtemp(join(tmpdir(), "discord-phoenix-sign-"));
    try {
        const plistPath = join(tempDirectory, "entitlements.plist");
        await writeFile(plistPath, formatEntitlementsPlist(entitlements), "utf8");
        await runCommand(CODESIGN, [
            "--force",
            "--sign",
            "-",
            "--options",
            "runtime",
            "--entitlements",
            plistPath,
            appPath
        ]);
    } finally {
        await rm(tempDirectory, { recursive: true, force: true });
    }
}

export async function resignMacAppsInDirectory(directory: string, onBundle?: (name: string) => void) {
    const entries = await readdir(directory, { withFileTypes: true });
    const bundles = entries.filter(entry => entry.isDirectory() && entry.name.endsWith(".app"));
    if (!bundles.length) {
        throw new Error("No macOS .app bundle found to sign.");
    }
    for (const bundle of bundles) {
        onBundle?.(bundle.name);
        await resignMacApp(join(directory, bundle.name));
    }
}
