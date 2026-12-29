import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { MarkdownAnswer } from "./MarkdownAnswer";

const sampleHits = [
  {
    id: "h:doc-1",
    title: "Draining Guide",
    content: "Configure pre_drain_delay_secs before shutdown.",
    metadata: {},
    score: 0.95,
  },
];

describe("MarkdownAnswer", () => {
  it("renders headings, lists, emphasis, inline code, tables, and clickable citations without corrupting snake_case", async () => {
    const user = userEvent.setup();
    const onCitationClick = vi.fn();

    const md = [
      "### 优雅下线步骤",
      "",
      "配置 **pre_drain_delay_secs** 和 `max_connection_age_secs` 并参考 [1]。",
      "",
      "- 先翻转 `/readyz` 为 503 [1]",
      "- 再等待 *in-flight* 请求结束",
      "",
      "| 参数 | 建议值 |",
      "| --- | --- |",
      "| `pre_drain_delay_secs` | 5 |",
    ].join("\n");

    render(
      <MarkdownAnswer
        content={md}
        hits={sampleHits}
        citations={[{ document_id: "h:doc-1", backend: "pgvector" }]}
        highlightedDocId={null}
        citationTooltip="Jump to hit"
        onCitationClick={onCitationClick}
      />,
    );

    expect(screen.getByRole("heading", { level: 3, name: "优雅下线步骤" })).toBeInTheDocument();
    const drainNodes = screen.getAllByText("pre_drain_delay_secs");
    expect(drainNodes.map((n) => n.tagName)).toEqual(["STRONG", "CODE"]);
    expect(screen.getByText("max_connection_age_secs").tagName).toBe("CODE");
    expect(screen.getByText("in-flight").tagName).toBe("EM");
    expect(screen.getByRole("table")).toBeInTheDocument();

    const citationButtons = screen.getAllByRole("button", { name: "[1]" });
    expect(citationButtons).toHaveLength(2);
    await user.click(citationButtons[0]);
    expect(onCitationClick).toHaveBeenCalledWith("h:doc-1");
  });

  it("handles unclosed fenced code blocks during SSE streaming and blocks unsafe links or raw HTML", () => {
    const md = [
      "Click [safe](https://aginix.shingaku.org) and [bad](javascript:alert(1)).",
      "",
      "<script>alert('xss')</script>",
      "",
      "```toml",
      "pre_drain_delay_secs = 5",
    ].join("\n");

    const { container } = render(
      <MarkdownAnswer
        content={md}
        hits={sampleHits}
        citations={[]}
        highlightedDocId={null}
        citationTooltip="Jump"
        onCitationClick={() => {}}
      />,
    );

    const safeLink = screen.getByRole("link", { name: "safe" });
    expect(safeLink).toHaveAttribute("href", "https://aginix.shingaku.org");
    expect(screen.queryByRole("link", { name: "bad" })).not.toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText("pre_drain_delay_secs = 5").tagName).toBe("CODE");
  });
});
