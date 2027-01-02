import type { PublicCitation, PublicSearchHit } from "./types";

export type JsonDiffKind = "added" | "removed" | "changed";

export interface JsonDiffRow {
  path: string;
  kind: JsonDiffKind;
  before?: string;
  after?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function flattenJson(
  value: unknown,
  prefix = "",
  out: Map<string, string> = new Map(),
): Map<string, string> {
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    if (keys.length === 0 && prefix) {
      out.set(prefix, "{}");
      return out;
    }
    for (const key of keys) {
      const nextPath = prefix ? `${prefix}.${key}` : key;
      flattenJson(value[key], nextPath, out);
    }
    return out;
  }
  out.set(prefix || "$", JSON.stringify(value));
  return out;
}

export function computeJsonDiff(beforeObj: unknown, afterObj: unknown): JsonDiffRow[] {
  const beforeMap = flattenJson(beforeObj);
  const afterMap = flattenJson(afterObj);
  const allPaths = Array.from(new Set([...beforeMap.keys(), ...afterMap.keys()])).sort();
  const rows: JsonDiffRow[] = [];

  for (const path of allPaths) {
    const hasBefore = beforeMap.has(path);
    const hasAfter = afterMap.has(path);
    const before = beforeMap.get(path);
    const after = afterMap.get(path);
    if (!hasBefore && hasAfter) {
      rows.push({ path, kind: "added", before: undefined, after });
    } else if (hasBefore && !hasAfter) {
      rows.push({ path, kind: "removed", before, after: undefined });
    } else if (before !== after) {
      rows.push({ path, kind: "changed", before, after });
    }
  }
  return rows;
}

export function formatAnswerAsMarkdown(
  answer: string,
  citations: PublicCitation[],
  hits: PublicSearchHit[],
): string {
  const trimmed = answer.trim();
  if (!citations.length) {
    return trimmed;
  }
  const refs = citations.map((c, idx) => {
    const matched = hits.find((h) => h.id === c.document_id);
    const title = matched?.title?.trim() || c.document_id;
    return `${idx + 1}. ${title} (\`${c.document_id}\`)`;
  });
  return `${trimmed}\n\n### References\n${refs.join("\n")}`;
}

export type ApiSnippetLang = "curl" | "python" | "typescript";

export interface ApiSnippetOptions {
  lang: ApiSnippetLang;
  origin: string;
  query: string;
  limit: number;
  answerMode: boolean;
  dataScopes?: string[];
}

export function buildApiSnippet(opts: ApiSnippetOptions): string {
  const base = (opts.origin || "https://aginix.shingaku.org").replace(/\/+$/, "");
  const endpoint = opts.answerMode ? `${base}/v1/search/stream` : `${base}/v1/search`;
  const payload: Record<string, unknown> = {
    query: opts.query || "Kubernetes graceful draining",
    limit: opts.limit,
    answer_mode: opts.answerMode,
  };
  if (opts.dataScopes && opts.dataScopes.length > 0) {
    payload.data_scopes = opts.dataScopes;
  }
  const jsonBody = JSON.stringify(payload, null, 2);
  const apiKeyPlaceholder = "agx_<YOUR_API_KEY>";

  if (opts.lang === "curl") {
    const streamFlag = opts.answerMode ? " -N" : "";
    const acceptHeader = opts.answerMode ? `\n  -H "Accept: text/event-stream" \\` : "";
    return (
      `curl${streamFlag} -X POST "${endpoint}" \\\n` +
      `  -H "Authorization: Bearer ${apiKeyPlaceholder}" \\\n` +
      `  -H "Content-Type: application/json" \\${acceptHeader}\n` +
      `  -d '${JSON.stringify(payload)}'`
    );
  }

  if (opts.lang === "python") {
    if (opts.answerMode) {
      return [
        "import json, urllib.request",
        "",
        `payload = ${jsonBody}`,
        `req = urllib.request.Request(`,
        `    "${endpoint}",`,
        `    data=json.dumps(payload).encode("utf-8"),`,
        `    headers={`,
        `        "Authorization": "Bearer ${apiKeyPlaceholder}",`,
        `        "Content-Type": "application/json",`,
        `        "Accept": "text/event-stream",`,
        `    },`,
        `    method="POST",`,
        `)`,
        `with urllib.request.urlopen(req, timeout=60) as resp:`,
        `    for raw_line in resp:`,
        `        print(raw_line.decode("utf-8"), end="")`,
      ].join("\n");
    }
    return [
      "import json, urllib.request",
      "",
      `payload = ${jsonBody}`,
      `req = urllib.request.Request(`,
      `    "${endpoint}",`,
      `    data=json.dumps(payload).encode("utf-8"),`,
      `    headers={`,
      `        "Authorization": "Bearer ${apiKeyPlaceholder}",`,
      `        "Content-Type": "application/json",`,
      `    },`,
      `    method="POST",`,
      `)`,
      `with urllib.request.urlopen(req, timeout=30) as resp:`,
      `    print(json.loads(resp.read().decode("utf-8")))`,
    ].join("\n");
  }

  if (opts.answerMode) {
    return [
      `const resp = await fetch("${endpoint}", {`,
      `  method: "POST",`,
      `  headers: {`,
      `    Authorization: "Bearer ${apiKeyPlaceholder}",`,
      `    "Content-Type": "application/json",`,
      `    Accept: "text/event-stream",`,
      `  },`,
      `  body: JSON.stringify(${jsonBody}),`,
      `});`,
      `const reader = resp.body!.getReader();`,
      `const decoder = new TextDecoder();`,
      `while (true) {`,
      `  const { done, value } = await reader.read();`,
      `  if (done) break;`,
      `  console.log(decoder.decode(value, { stream: true }));`,
      `}`,
    ].join("\n");
  }

  return [
    `const resp = await fetch("${endpoint}", {`,
    `  method: "POST",`,
    `  headers: {`,
    `    Authorization: "Bearer ${apiKeyPlaceholder}",`,
    `    "Content-Type": "application/json",`,
    `  },`,
    `  body: JSON.stringify(${jsonBody}),`,
    `});`,
    `const data = await resp.json();`,
    `console.log(data);`,
  ].join("\n");
}
