// The code search has no `format` argument, so its rows are read back off the
// rendered text. An unrecognised line costs a comment, never the step.

const KINDS = [
  {
    kind: "dangerous call",
    re: /^candidate (?<cwe>\S+) (?<pattern>\S+) dangerous call at (?<file>[^\s:]+):(?<line>\d+)$/,
    title: (g) => `${g.cwe} candidate: ${g.pattern}`,
  },
  {
    kind: "dependency",
    re: /^AFFECTED (?<pin>\S+) \((?<ecosystem>[^)]+)\) dependency at (?<file>[^\s:]+):(?<line>\d+)(?:: (?<detail>.+))?$/,
    title: (g) => `${g.pin} (${g.ecosystem}): affected`,
  },
  {
    kind: "vulnerable library code",
    re: /^AFFECTED vulnerable library code in (?<file>[^\s:]+):(?<line>\d+)(?:: (?<detail>.+))?$/,
    title: () => "vulnerable library code",
  },
  {
    // The format name is prose and can hold spaces, so the greedy `.+` ends at
    // the LAST ` at `, the one the site is rendered after.
    kind: "secret",
    re: /^CANDIDATE secret: (?<format>.+) at (?<file>[^\s:]+):(?<line>\d+)$/,
    title: (g) => `secret candidate: ${g.format}`,
  },
];

function matchRow(line) {
  for (const k of KINDS) {
    const m = k.re.exec(line);
    if (!m) continue;
    const g = m.groups;
    return {
      kind: k.kind, file: g.file, line: Number(g.line),
      title: k.title(g), detail: g.detail || "",
    };
  }
  return null;
}

/** Indented continuation lines are a row's detail. Indentation under a skipped row
 * attaches to nothing, rather than to the last row read. */
export function scanRows(text) {
  const rows = [];
  let open = null;
  for (const line of text.split("\n")) {
    if (/^\s/.test(line)) {
      if (open && !open.detail) open.detail = line.trim();
      continue;
    }
    open = matchRow(line);
    if (open) rows.push(open);
  }
  return rows;
}

/** One row in the comment shape the pin findings use. Every scan row is a
 * warning: a candidate is a pattern match with no confirmation behind it. */
export const scanComment = (row) => ({
  level: "warning", file: row.file, line: row.line,
  title: `${row.title} (${row.kind})`,
  body: row.detail || row.kind,
});

/** A scan that was not run, did not complete, or had nothing to read. */
export const NO_SCAN = Object.freeze({ rows: [], head: "" });

const cell = (s) => s.replace(/\|/g, "\\|");

/** The scan's lines of the summary comment: what it covered, in the report's
 * own head line, then a row per finding. */
export function scanSection(scan) {
  if (!scan.head) return [];
  const lines = ["", "### Source scan of the change", "",
    `${scan.head} ${scan.rows.length} reported below, each commented on its ` +
    "line. Advisory: a scan row never fails this step."];
  if (scan.rows.length) {
    lines.push("", "| Finding | Where | Detail |", "|---|---|---|");
    for (const r of scan.rows) {
      lines.push(`| ${cell(r.title)} | ${r.file}:${r.line} | ${cell(r.detail || r.kind)} |`);
    }
  }
  return lines;
}

/** One code search over the change's source diff. Skytale and the diff are
 * injected: the dependency half of the action owns both. */
export class ScanRun {
  constructor({ client, readDiff, log = console.log }) {
    this.client = client;
    this.readDiff = readDiff;
    this.log = log;
  }

  /** A scan that refused or errored is only a warning: it must not turn a
   * clean dependency search into a red step. */
  async run() {
    const diff = this.readDiff();
    if (!diff.trim()) return NO_SCAN;
    let text;
    try {
      text = await this.client.scan({ diff });
    } catch (err) {
      this.log(`::warning::the source scan did not complete: ${err.message}`);
      return NO_SCAN;
    }
    return { rows: scanRows(text), head: text.split("\n")[0] };
  }
}
