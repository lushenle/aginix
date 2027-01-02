import {
  buildApiSnippet,
  computeJsonDiff,
  formatAnswerAsMarkdown,
} from "./workbench";

describe("workbench helpers", () => {
  it("computes added, removed, and changed JSON diff rows", () => {
    const diffs = computeJsonDiff(
      { max_tasks: 16, chat_model: "deepseek-flash", old_key: 1 },
      { max_tasks: 24, chat_model: "deepseek-flash", new_key: true },
    );
    expect(diffs).toEqual([
      { path: "max_tasks", kind: "changed", before: "16", after: "24" },
      { path: "new_key", kind: "added", before: undefined, after: "true" },
      { path: "old_key", kind: "removed", before: "1", after: undefined },
    ]);
  });

  it("formats grounded Markdown answer with numbered citations", () => {
    const md = formatAnswerAsMarkdown(
      "先翻转 /readyz [1]。",
      [{ document_id: "doc-1", backend: "pgvector" }],
      [
        {
          id: "doc-1",
          title: "Draining Guide",
          content: "...",
          metadata: {},
          score: 0.9,
        },
      ],
    );
    expect(md).toContain("先翻转 /readyz [1]。");
    expect(md).toContain("1. Draining Guide (`doc-1`)");
  });

  it("generates curl, python, and typescript snippets with placeholder agx_ key only", () => {
    for (const lang of ["curl", "python", "typescript"] as const) {
      const code = buildApiSnippet({
        lang,
        origin: "https://aginix.shingaku.org",
        query: "graceful draining",
        limit: 5,
        answerMode: true,
        dataScopes: ["docs"],
      });
      expect(code).toContain("agx_<YOUR_API_KEY>");
      expect(code).toContain("/v1/search/stream");
      expect(code).toContain('"data_scopes"');
      expect(code).not.toContain("aginix_console_session");
    }
  });
});
