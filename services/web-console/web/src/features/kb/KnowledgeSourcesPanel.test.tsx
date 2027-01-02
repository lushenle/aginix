import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../../i18n";
import * as api from "../../lib/api";
import type {
  IngestSourceRecord,
  IngestSyncJobRecord,
  KnowledgeSpaceRecord,
} from "../../lib/types";
import { KnowledgeSourcesPanel } from "./KnowledgeSourcesPanel";

const sampleSpaces: KnowledgeSpaceRecord[] = [
  {
    space_id: "sp_docs",
    tenant_id: "t1",
    data_scope: "docs",
    name: "Docs Space",
    description: "",
    is_default: true,
    default_sensitivity: "internal",
    revision: 1,
    document_count: 5,
    folder_count: 2,
    created_at: "2027-01-02T00:00:00Z",
    updated_at: "2027-01-02T00:00:00Z",
  },
];

const sampleSource: IngestSourceRecord = {
  source_id: "src_1",
  tenant_id: "t1",
  space_id: "sp_docs",
  data_scope: "docs",
  kind: "web_url",
  name: "Official Site",
  config: { mode: "single", url: "https://docs.example.com/intro" },
  secret_configured: false,
  llm_secret_configured: false,
  extraction_mode: "deterministic",
  sync_interval_secs: 3600,
  delete_policy: "keep",
  enabled: true,
  revision: 1,
  created_at: "2027-01-02T00:00:00Z",
  updated_at: "2027-01-02T00:00:00Z",
};

const sampleJob: IngestSyncJobRecord = {
  job_id: "job_1",
  source_id: "src_1",
  tenant_id: "t1",
  trigger: "manual",
  status: "queued",
  added_docs: 0,
  updated_docs: 0,
  skipped_docs: 0,
  deleted_docs: 0,
  failed_docs: 0,
  llm_degraded_docs: 0,
  attempt: 0,
  max_attempts: 3,
};

describe("KnowledgeSourcesPanel", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("lists sources and jobs, probes connectivity, triggers sync, and cancels queued job", async () => {
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([sampleSource]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([sampleJob]);
    const probeSpy = vi
      .spyOn(api, "probeKBSource")
      .mockResolvedValue({ ok: true, message: "HTTP 200 OK" });
    const syncSpy = vi
      .spyOn(api, "triggerKBSourceSync")
      .mockResolvedValue({ ...sampleJob, job_id: "job_2" });
    const cancelSpy = vi
      .spyOn(api, "cancelKBSyncJob")
      .mockResolvedValue({ status: "cancelled", job_id: "job_1" });
    const onSynced = vi.fn();

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
          onSynced={onSynced}
        />
      </I18nProvider>,
    );

    expect(await screen.findByText("Official Site")).toBeTruthy();
    expect(screen.getByText("job_1")).toBeTruthy();

    fireEvent.click(screen.getByText(/连通性检测|Probe/));
    await waitFor(() => expect(probeSpy).toHaveBeenCalledWith("src_1"));
    expect(await screen.findByText(/HTTP 200 OK/)).toBeTruthy();

    fireEvent.click(screen.getByText(/立即同步|Sync Now/));
    await waitFor(() => expect(syncSpy).toHaveBeenCalledWith("src_1"));
    expect(onSynced).toHaveBeenCalled();

    fireEvent.click(screen.getByText(/取消|Cancel/));
    await waitFor(() => expect(cancelSpy).toHaveBeenCalledWith("job_1"));
  });

  it("shows not-configured notice when ingest-agent returns 503", async () => {
    vi.spyOn(api, "fetchKBSources").mockRejectedValue(
      new api.ApiError({ status: 503, code: "ingest_agent_not_configured" }),
    );
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    expect(await screen.findByRole("status")).toBeTruthy();
    expect(screen.getByText(/ingest-agent/)).toBeTruthy();
  });

  it("uploads multi-file / zip batch and renders per-file results", async () => {
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);
    const uploadSpy = vi.spyOn(api, "uploadKBBatchFiles").mockResolvedValue({
      total: 2,
      results: [
        { file: "guide/intro.md", status: "uploaded", document_id: "doc_1" },
        { file: "guide/dup.md", status: "skipped", document_id: "doc_2" },
      ],
    });

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    await screen.findByText(/暂无已配置的数据源|No ingest sources/);
    const input = screen.getByLabelText(/多文件 \/ ZIP 批量导入|Multi-File \/ ZIP Batch Upload/);
    const zipFile = new File(["zipdata"], "docs.zip", { type: "application/zip" });
    fireEvent.change(input, { target: { files: [zipFile] } });
    fireEvent.click(screen.getByText(/开始批量导入|Upload Batch/));

    await waitFor(() => expect(uploadSpy).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("guide/intro.md")).toBeTruthy();
    expect(screen.getByText("guide/dup.md")).toBeTruthy();
  });

  it("splits owner/repo into separate owner and repo fields when creating a GitHub source", async () => {
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);
    const createSpy = vi.spyOn(api, "createKBSource").mockResolvedValue({
      ...sampleSource,
      kind: "github",
      name: "Eng Wiki",
      config: { owner: "acme", repo: "docs", branch: "main", path_prefix: "guides" },
    });

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    await screen.findByText(/暂无已配置的数据源|No ingest sources/);
    fireEvent.click(screen.getByText(/新建数据源|New Source/));

    fireEvent.change(screen.getByPlaceholderText(/官方文档站点|Official Docs/), {
      target: { value: "Eng Wiki" },
    });
    fireEvent.change(screen.getByLabelText(/来源类型|Source Kind/), {
      target: { value: "github" },
    });
    fireEvent.change(screen.getByPlaceholderText("owner/repo"), {
      target: { value: "acme/docs" },
    });
    fireEvent.change(screen.getByPlaceholderText("docs/"), {
      target: { value: "guides" },
    });
    fireEvent.click(screen.getByText(/创建数据源|Create Source/));

    await waitFor(() => expect(createSpy).toHaveBeenCalledTimes(1));
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "github",
        name: "Eng Wiki",
        config: {
          owner: "acme",
          repo: "docs",
          branch: "main",
          path_prefix: "guides",
        },
      }),
    );
  });

  it("edits an existing source with sitemap options via updateKBSource", async () => {
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([sampleSource]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);
    const updateSpy = vi.spyOn(api, "updateKBSource").mockResolvedValue({
      ...sampleSource,
      name: "Official Sitemap",
      config: {
        mode: "sitemap",
        url: "https://docs.example.com/sitemap.xml",
        url_prefix: "https://docs.example.com/guide/",
        max_pages: 80,
      },
      enabled: false,
    });

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    expect(await screen.findByText("Official Site")).toBeTruthy();
    fireEvent.click(screen.getByText(/编辑|Edit/));

    const kindSelect = screen.getByLabelText(/来源类型|Source Kind/) as HTMLSelectElement;
    expect(kindSelect.disabled).toBe(true);

    fireEvent.change(screen.getByPlaceholderText(/官方文档站点|Official Docs/), {
      target: { value: "Official Sitemap" },
    });
    fireEvent.change(screen.getByLabelText(/抓取模式|Fetch Mode/), {
      target: { value: "sitemap" },
    });
    fireEvent.change(screen.getByPlaceholderText("https://docs.example.com/sitemap.xml"), {
      target: { value: "https://docs.example.com/sitemap.xml" },
    });
    fireEvent.change(screen.getByPlaceholderText("https://docs.example.com/guide/"), {
      target: { value: "https://docs.example.com/guide/" },
    });
    fireEvent.change(screen.getByLabelText(/最大页数|Max Pages/), {
      target: { value: "80" },
    });
    fireEvent.click(screen.getByLabelText(/启用定时同步|Enable scheduled sync/));

    fireEvent.click(screen.getByText(/保存修改|Save Changes/));

    await waitFor(() => expect(updateSpy).toHaveBeenCalledTimes(1));
    expect(updateSpy).toHaveBeenCalledWith(
      "src_1",
      expect.objectContaining({
        name: "Official Sitemap",
        config: {
          mode: "sitemap",
          url: "https://docs.example.com/sitemap.xml",
          url_prefix: "https://docs.example.com/guide/",
          max_pages: 80,
        },
        enabled: false,
      }),
    );
  });

  it("parses comma-separated GitHub extensions when creating a GitHub source", async () => {
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);
    const createSpy = vi.spyOn(api, "createKBSource").mockResolvedValue({
      ...sampleSource,
      kind: "github",
      name: "Docs Repo",
      config: { owner: "acme", repo: "docs", branch: "main", path_prefix: "", extensions: [".md", ".txt"] },
    });

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    await screen.findByText(/暂无已配置的数据源|No ingest sources/);
    fireEvent.click(screen.getByText(/新建数据源|New Source/));
    fireEvent.change(screen.getByPlaceholderText(/官方文档站点|Official Docs/), {
      target: { value: "Docs Repo" },
    });
    fireEvent.change(screen.getByLabelText(/来源类型|Source Kind/), {
      target: { value: "github" },
    });
    fireEvent.change(screen.getByPlaceholderText("owner/repo"), {
      target: { value: "acme/docs" },
    });
    fireEvent.change(screen.getByPlaceholderText(".md, .txt, .rst"), {
      target: { value: ".md, .txt , " },
    });
    fireEvent.click(screen.getByText(/创建数据源|Create Source/));

    await waitFor(() => expect(createSpy).toHaveBeenCalledTimes(1));
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "github",
        config: {
          owner: "acme",
          repo: "docs",
          branch: "main",
          path_prefix: "",
          extensions: [".md", ".txt"],
        },
      }),
    );
  });

  it("preserves original data_scope, blocks cross-scope moves, and clears target_folder_id on same-scope space move", async () => {
    const twoDocsSpaces: KnowledgeSpaceRecord[] = [
      sampleSpaces[0],
      {
        ...sampleSpaces[0],
        space_id: "sp_docs_2",
        name: "Docs Archive",
        is_default: false,
      },
    ];
    const opsSource: IngestSourceRecord = {
      ...sampleSource,
      source_id: "src_ops",
      space_id: "sp_ops",
      data_scope: "ops",
      target_folder_id: "fld_ops_1",
      name: "Ops Runbook",
    };
    const docsSource: IngestSourceRecord = {
      ...sampleSource,
      source_id: "src_docs",
      space_id: "sp_docs",
      data_scope: "docs",
      target_folder_id: "fld_docs_1",
      name: "Docs Guide",
    };
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([opsSource, docsSource]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);
    const updateSpy = vi.spyOn(api, "updateKBSource").mockResolvedValue(opsSource);

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={twoDocsSpaces}
          scopes={["docs", "ops"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    expect(await screen.findByText("Ops Runbook")).toBeTruthy();
    const editButtons = screen.getAllByText(/编辑|Edit/);
    fireEvent.click(editButtons[0]);

    // 1. Editing an ops source only offers ops spaces (no cross-scope docs spaces) and preserves data_scope ("ops").
    const editForm = screen.getByPlaceholderText(/官方文档站点|Official Docs/).closest("form")!;
    const editSpaceSelect = within(editForm).getByLabelText(/目标业务域|Target Space/) as HTMLSelectElement;
    expect(Array.from(editSpaceSelect.options).map((o) => o.value)).toEqual(["sp_ops"]);

    fireEvent.change(within(editForm).getByPlaceholderText(/官方文档站点|Official Docs/), {
      target: { value: "Ops Runbook v2" },
    });
    fireEvent.click(within(editForm).getByText(/保存修改|Save Changes/));
    await waitFor(() => expect(updateSpy).toHaveBeenCalledTimes(1));
    expect(updateSpy).toHaveBeenLastCalledWith(
      "src_ops",
      expect.objectContaining({
        space_id: "sp_ops",
        data_scope: "ops",
        target_folder_id: undefined,
        name: "Ops Runbook v2",
      }),
    );

    // 2. Moving a docs source to another docs space clears target_folder_id with "".
    fireEvent.click(screen.getAllByText(/编辑|Edit/)[1]);
    const editForm2 = screen.getByPlaceholderText(/官方文档站点|Official Docs/).closest("form")!;
    fireEvent.change(within(editForm2).getByLabelText(/目标业务域|Target Space/), {
      target: { value: "sp_docs_2" },
    });
    fireEvent.click(within(editForm2).getByText(/保存修改|Save Changes/));
    await waitFor(() => expect(updateSpy).toHaveBeenCalledTimes(2));
    expect(updateSpy).toHaveBeenLastCalledWith(
      "src_docs",
      expect.objectContaining({
        space_id: "sp_docs_2",
        data_scope: "docs",
        target_folder_id: "",
      }),
    );
  });

  it("defaults sitemap max_pages to 50 when editing a source with null max_pages", async () => {
    const nullMaxPagesSource: IngestSourceRecord = {
      ...sampleSource,
      source_id: "src_sitemap",
      name: "Docs Sitemap",
      config: { mode: "sitemap", url: "https://docs.example.com/sitemap.xml", max_pages: null },
    };
    vi.spyOn(api, "fetchKBSources").mockResolvedValue([nullMaxPagesSource]);
    vi.spyOn(api, "fetchKBSyncJobs").mockResolvedValue([]);
    const updateSpy = vi.spyOn(api, "updateKBSource").mockResolvedValue(nullMaxPagesSource);

    render(
      <I18nProvider>
        <KnowledgeSourcesPanel
          spaces={sampleSpaces}
          scopes={["docs"]}
          selectedSpaceId="sp_docs"
          selectedFolderId=""
          canWrite
        />
      </I18nProvider>,
    );

    expect(await screen.findByText("Docs Sitemap")).toBeTruthy();
    fireEvent.click(screen.getByText(/编辑|Edit/));
    fireEvent.change(screen.getByPlaceholderText(/官方文档站点|Official Docs/), {
      target: { value: "Docs Sitemap Renamed" },
    });
    fireEvent.click(screen.getByText(/保存修改|Save Changes/));

    await waitFor(() => expect(updateSpy).toHaveBeenCalledTimes(1));
    expect(updateSpy).toHaveBeenCalledWith(
      "src_sitemap",
      expect.objectContaining({
        name: "Docs Sitemap Renamed",
        config: {
          mode: "sitemap",
          url: "https://docs.example.com/sitemap.xml",
          max_pages: 50,
        },
      }),
    );
  });
});
