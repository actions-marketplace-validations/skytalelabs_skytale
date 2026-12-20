// The action's search through Skytale's MCP stdio server. Plain Node.js with
// no dependencies, so it runs on any runner that runs actions.
import { spawn, execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { appendFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline";
import { NO_SCAN, ScanRun, scanComment, scanSection } from "./scan.mjs";

// Exactly the formats Skytale has a parser for; any other file is reported
// as an "unrecognised manifest", never guessed at.
export const MANIFESTS = [
  "*requirements*.txt", "constraints.txt", "pyproject.toml", "poetry.lock", "uv.lock",
  "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "Cargo.lock", "go.mod", "go.sum",
  "Gemfile.lock", "mix.lock", "pom.xml", "gradle.lockfile", "packages.lock.json",
  "composer.lock", "conan.lock", "vcpkg.json", "Manifest.toml", "pubspec.lock",
  "Package.resolved", "renv.lock", "*.project.freeze", "*.opam.locked",
  "*.spdx.json", "*.cdx.json",
  "Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile", "Containerfile", "Containerfile.*",
];

const FAIL_ON = ["any", "high", "critical", "exploited", "never"];
const SEVERITY = ["", "low", "moderate", "medium", "high", "critical"];

// As git pathspecs: each name at the top of the tree or in any directory.
const PATHSPECS = MANIFESTS.map((g) => `:(glob)**/${g}`);
// The rest of the tree: a diff search reads the manifests it names, so the
// source half of the change leaves them out rather than search them twice.
const SOURCE_PATHSPECS = [".", ...MANIFESTS.map((g) => `:(exclude,glob)**/${g}`)];

const rank = (severity) => Math.max(0, SEVERITY.indexOf((severity || "").toLowerCase()));

const git = (args, opts = {}) =>
  execFileSync("git", args, { encoding: "utf8", maxBuffer: 256 << 20, ...opts });

const tryGit = (args) => {
  try {
    return git(args, { stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return "";
  }
};

/** The commit the change is judged from: the merge base of `base` and HEAD,
 * fetching `base` when the checkout does not have it. "" when there is none. */
export function judgedFrom(base) {
  if (!base || /^0+$/.test(base)) return "";
  if (!tryGit(["cat-file", "-t", `${base}^{commit}`])) tryGit(["fetch", "--no-tags", "origin", base]);
  if (!tryGit(["cat-file", "-t", `${base}^{commit}`])) return "";
  const mergeBase = tryGit(["merge-base", base, "HEAD"]);
  if (mergeBase) return mergeBase;
  console.log(`::warning::No merge base with ${base} in this checkout (shallow clone?); ` +
    "diffing against it directly. Check out with fetch-depth: 0 for an exact result.");
  return base;
}

/** The key file's wrapping id, derived from the API key so a cached home opens only
 * where the secret is. action.yml deletes it before the cache is saved. */
export const deviceIdFor = (apiKey) =>
  createHmac("sha384", apiKey).update("skytale-ci device id").digest("hex");

export function bindHome(home, apiKey) {
  const dir = join(home, "data");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(join(dir, "device_id"), deviceIdFor(apiKey) + "\n", { mode: 0o600 });
}

/** A reply line. A line that is not json is the scanner's own error message, so
 * the call fails with it rather than with a parse error that hides it. */
export function parseReply(line) {
  try {
    return JSON.parse(line);
  } catch {
    throw new Error(line.trim());
  }
}

/** The search tool over Skytale's MCP server on stdin and stdout. */
export class Client {
  constructor(bin) {
    this.proc = spawn(bin, [], { stdio: ["pipe", "pipe", "inherit"] });
    this.lines = createInterface({ input: this.proc.stdout })[Symbol.asyncIterator]();
    this.nextId = 0;
  }

  async start() {
    await this.request("initialize", {
      protocolVersion: "2025-06-18", capabilities: {},
      clientInfo: { name: "skytale-action", version: "1" },
    });
    this.write({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
  }

  write(msg) {
    this.proc.stdin.write(JSON.stringify(msg) + "\n");
  }

  async request(method, params) {
    const id = ++this.nextId;
    this.write({ jsonrpc: "2.0", id, method, params });
    for (;;) {
      const { value, done } = await this.lines.next();
      if (done) throw new Error("Skytale exited before it answered");
      if (!value.trim()) continue;
      const msg = parseReply(value);
      if (msg.id !== id) continue;
      if (msg.error) throw new Error(`Skytale refused the call: ${msg.error.message}`);
      return msg.result;
    }
  }

  /** The answer's text items. A diff is answered with the dependencies
   * report first and the code findings after it. */
  async search(args) {
    const result = await this.request("tools/call", { name: "search", arguments: args });
    const texts = result.content.map((c) => c.text || "");
    if (result.isError) throw new Error(texts.join(""));
    return texts;
  }

  /** The dependencies report, for `dependencies` or a manifest `diff`. */
  async dependencies(args) {
    return JSON.parse((await this.search(args))[0]);
  }

  /** The code search has no json format: its answer is the rendered report. */
  async scan(args) {
    const texts = await this.search(args);
    return texts[texts.length - 1];
  }

  close() {
    this.proc.stdin.end();
  }
}

const exploited = (advisory) => {
  const e = advisory.exploitation || {};
  return Boolean(e.kev || (e.ssvc && e.ssvc.active));
};

/** A pin standing for a range of versions has no version of its own. */
const pinVersion = (p) => p.version ?? `${p.version_range.from} to ${p.version_range.to}`;

/** The affected pins of one report, at the file and line the diff gives;
 * a whole-file report places no pin on a line, so its rows name `file` only. */
export function findings(report, file) {
  return (report.pins || []).filter((p) => p.status === "affected").map((p) => {
    const advisories = p.advisories || [];
    const top = (list) => list.map((a) => a.severity || "").sort((a, b) => rank(b) - rank(a))[0] || "";
    const fixable = advisories.filter((a) => a.fixed_in);
    return {
      file: p.file || file, line: p.line || 0, ecosystem: p.ecosystem, name: p.name,
      version: pinVersion(p), severity: top(advisories), exploited: advisories.some(exploited),
      fixable: fixable.length > 0, fixedSeverity: top(fixable), fixedExploited: fixable.some(exploited),
      advisories: advisories.map((a) => a.id), more: p.more_advisories || 0,
      fixed: (p.upgrade && p.upgrade.fixed) || "", via: p.via || [],
    };
  });
}

/** A file diff mode cannot read from its added lines, searched whole; with its
 * base version beside it, only the pins the change added are checked. */
async function followUp(client, path, { readFile, readBase, log }) {
  const base = readBase(path);
  const report = await client.dependencies({
    dependencies: readFile(path), filename: basename(path), ...(base ? { base } : {}),
  });
  log(report.base
    ? `::notice::${path}: searched the ${report.summary.pins} pin(s) the change added; ` +
      `${report.base.unchanged} already there were not checked.`
    : `::notice::${path}: diff mode cannot read this format from added lines alone and ` +
      "there is no base version to compare against; searched the whole file.");
  return report;
}

/** Every finding of the change, or of the repository. */
export async function searchAll(client, { from, readFile = (f) => readFileSync(f, "utf8"),
  log = console.log }) {
  const out = { findings: [], errors: 0, files: [] };
  const add = (report, file) => {
    out.findings.push(...findings(report, file));
    out.errors += report.summary.error;
  };
  const whole = async (file) => add(await client.dependencies({ dependencies: readFile(file), filename: basename(file) }), file);
  if (from) {
    const diff = git(["diff", "--no-color", from, "HEAD", "--", ...PATHSPECS]);
    if (!diff.trim()) return out;
    const report = await client.dependencies({ diff });
    add(report, "");
    const readBase = (path) => tryGit(["show", `${from}:${path}`]);
    for (const f of (report.diff && report.diff.files) || []) {
      out.files.push(f.path);
      // A format read only as a whole document gets its own call.
      if (f.note && !f.pins) add(await followUp(client, f.path, { readFile, readBase, log }), f.path);
    }
  } else {
    out.files = git(["ls-files", "--", ...PATHSPECS])
      .split("\n").filter(Boolean);
    for (const file of out.files) await whole(file);
  }
  return out;
}

const escData = (s) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

/** The one comment shape of the action: a level, the file and line it
 * attaches to, a title and a body. Both halves render through it. */
export function command({ level, file, line, title, body }) {
  const where = file ? `file=${escProp(file)},${line ? `line=${line},` : ""}` : "";
  return `::${level} ${where}title=${escProp(title)}::${escData(body)}`;
}

export function annotation(f) {
  const level = rank(f.severity) >= rank("high") || f.exploited ? "error" : "warning";
  const title = `${f.name} ${f.version} (${f.ecosystem}): ${f.severity || "affected"}` +
    (f.exploited ? ", known exploited" : "");
  const more = f.more ? ` and ${f.more} more` : "";
  const fix = f.fixed ? `upgrade to ${f.fixed}` : "no fixed release";
  const via = f.via.length ? ` Pulled in by ${f.via.join(" > ")}.` : "";
  return command({
    level, file: f.file, line: f.line, title,
    body: `${f.advisories.join(", ")}${more}: ${fix}.${via}`,
  });
}

export function summary(out, scan, scope) {
  const exploitedCount = out.findings.filter((f) => f.exploited).length;
  const lines = [
    "## Skytale", "",
    `${scope === "changed" ? "Pins this change adds" : "Every manifest in the repository"}: ` +
      `${out.findings.length} affected (${exploitedCount} known exploited), ` +
      `${out.errors} could not be checked, across ${out.files.length} manifest file(s). ` +
      "Every search left the runner encrypted; no package name was sent.",
  ];
  if (out.findings.length) {
    lines.push("", "| Pin | Where | Severity | Advisories | Upgrade to |", "|---|---|---|---|---|");
    for (const f of out.findings) {
      lines.push(`| ${f.name} ${f.version} (${f.ecosystem}) | ${f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : "-"} | ` +
        `${f.severity || "-"}${f.exploited ? ", exploited" : ""} | ${f.advisories.join(", ")} | ${f.fixed || "-"} |`);
    }
  }
  return lines.concat(scanSection(scan)).join("\n") + "\n";
}

const AGENT_BRIEF = [
  "# Security findings", "",
  "Skytale found the problems below on the last push. " +
    "Upgrade each affected package to the version under \"Upgrade to\", or replace it " +
    "where there is none, and fix each source-scan finding that is real. This file is " +
    "rewritten on every push and removed once a push is clean.", "", "",
].join("\n");

/** The findings as a repository file, for a coding agent that reads the repository
 * rather than the workflow run. "" when there is nothing to fix. */
export function agentNote(out, scan, scope) {
  if (!out.findings.length && !scan.rows.length) return "";
  return AGENT_BRIEF + summary(out, scan, scope);
}

/** Writes the note, or removes a stale one once the run is clean. */
export function writeFindingsFile(path, note) {
  if (note) writeFileSync(path, note);
  else rmSync(path, { force: true });
}

/** 1 when a finding meets fail-on, 2 when a pin could not be checked, else 0.
 * Without failUnfixed, only advisories with a fixed release can meet fail-on. */
export function exitStatus(out, failOn, failUnfixed = true) {
  if (failOn === "never") return 0;
  const fails = failUnfixed
    ? (f) => failOn === "any" || (failOn === "exploited" ? f.exploited : rank(f.severity) >= rank(failOn))
    : (f) => f.fixable && (failOn === "any" || (failOn === "exploited" ? f.fixedExploited
      : rank(f.fixedSeverity) >= rank(failOn)));
  if (out.findings.some(fails)) return 1;
  return out.errors ? 2 : 0;
}

/** Everything one run reports. The exit status follows the pin findings alone
 * (fail-on); scan rows are advisory. */
export function report(out, scan, scope, failOn, env) {
  const status = exitStatus(out, failOn, env.SKYTALE_ACTION_FAIL_ON_UNFIXED !== "false");
  for (const f of out.findings) console.log(annotation(f));
  for (const row of scan.rows) console.log(command(scanComment(row)));
  const text = summary(out, scan, scope);
  console.log(text);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, text);
  if (env.GITHUB_OUTPUT) {
    appendFileSync(env.GITHUB_OUTPUT, `affected=${out.findings.length}\n` +
      `exploited=${out.findings.filter((f) => f.exploited).length}\n` +
      `scan_findings=${scan.rows.length}\nstatus=${status}\n`);
  }
  if (env.SKYTALE_ACTION_FINDINGS_FILE) writeFindingsFile(env.SKYTALE_ACTION_FINDINGS_FILE, agentNote(out, scan, scope));
  if (out.errors) console.log(`::warning::${out.errors} pin(s) could not be checked.`);
  return status;
}

async function main(env) {
  if (!env.SKYTALE_API_KEY) {
    throw new Error("No api-key given. Pass your Skytale API key from a secret: api-key: ${{ secrets.SKYTALE_API_KEY }}"
      + ". Sign up with Google, GitHub or your email at https://beta.skytalelabs.com/ for a key, or copy the api_key= line of ~/.skytale/config from a machine that has one.");
  }
  const failOn = env.SKYTALE_ACTION_FAIL_ON || "any";
  if (!FAIL_ON.includes(failOn)) throw new Error(`fail-on must be one of ${FAIL_ON.join(", ")}`);
  const scope = env.SKYTALE_ACTION_SCOPE || (env.SKYTALE_ACTION_BASE && !/^0+$/.test(env.SKYTALE_ACTION_BASE) ? "changed" : "all");
  if (!["changed", "all"].includes(scope)) throw new Error("scope must be changed or all");
  let from = "";
  if (scope === "changed") {
    from = judgedFrom(env.SKYTALE_ACTION_BASE);
    if (!from) throw new Error(`scope changed needs a base commit; ${env.SKYTALE_ACTION_BASE || "none"} is not one here`);
  }
  bindHome(env.SKYTALE_HOME, env.SKYTALE_API_KEY);
  const client = new Client(env.SKYTALE_ACTION_BIN);
  let out, scan = NO_SCAN;
  try {
    await client.start();
    out = await searchAll(client, { from });
    // The same diff the dependency search read, without its manifests: the code search
    // reads source files, which are the rest of it.
    if (from) {
      scan = await new ScanRun({ client,
        readDiff: () => git(["diff", "--no-color", from, "HEAD", "--", ...SOURCE_PATHSPECS]) }).run();
    }
  } finally {
    client.close();
  }
  return report(out, scan, scope, failOn, env);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.env).then((code) => process.exit(code), (err) => {
    console.log(`::error::${escData(err.message)}`);
    process.exit(2);
  });
}
