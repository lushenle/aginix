import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../../i18n";
import type { KnowledgeFolderRecord, KnowledgeSpaceRecord } from "../../lib/types";
import { KnowledgeSpacesSidebar } from "./KnowledgeSpacesSidebar";

const sampleSpaces: KnowledgeSpaceRecord[] = [
  {
    space_id: "sp_default",
    tenant_id: "t1",
    data_scope: "docs",
    name: "Default",
    description: "",
    is_default: true,
    default_sensitivity: "internal",
    revision: 1,
    document_count: 3,
    folder_count: 1,
    created_at: "2027-01-02T00:00:00Z",
    updated_at: "2027-01-02T00:00:00Z",
  },
  {
    space_id: "sp_backend",
    tenant_id: "t1",
    data_scope: "docs",
    name: "Backend",
    description: "",
    is_default: false,
    default_sensitivity: "internal",
    revision: 1,
    document_count: 2,
    folder_count: 2,
    created_at: "2027-01-02T00:00:00Z",
    updated_at: "2027-01-02T00:00:00Z",
  },
];

const sampleFolders: KnowledgeFolderRecord[] = [
  {
    folder_id: "fld_1",
    tenant_id: "t1",
    space_id: "sp_backend",
    parent_id: null,
    name: "postgres",
    path: "/postgres",
    depth: 1,
    document_count: 2,
    created_at: "2027-01-02T00:00:00Z",
    updated_at: "2027-01-02T00:00:00Z",
  },
];

describe("KnowledgeSpacesSidebar", () => {
  it("selects spaces/folders, creates a new space, and protects default space from deletion", async () => {
    const onSelectSpace = vi.fn();
    const onSelectFolder = vi.fn();
    const onCreateSpace = vi.fn().mockResolvedValue(undefined);
    const onDeleteSpace = vi.fn().mockResolvedValue(undefined);
    const onCreateFolder = vi.fn().mockResolvedValue(undefined);
    const onRenameFolder = vi.fn().mockResolvedValue(undefined);
    const onDeleteFolder = vi.fn().mockResolvedValue(undefined);

    render(
      <I18nProvider>
        <KnowledgeSpacesSidebar
          scopes={["docs", "ops"]}
          spaces={sampleSpaces}
          folders={sampleFolders}
          selectedSpaceId="sp_backend"
          selectedFolderId=""
          canWrite={true}
          onSelectSpace={onSelectSpace}
          onSelectFolder={onSelectFolder}
          onCreateSpace={onCreateSpace}
          onDeleteSpace={onDeleteSpace}
          onCreateFolder={onCreateFolder}
          onRenameFolder={onRenameFolder}
          onDeleteFolder={onDeleteFolder}
        />
      </I18nProvider>,
    );

    // Only non-default space has a delete button.
    const deleteSpaceBtns = screen.getAllByRole("button", { name: "Delete Space" });
    expect(deleteSpaceBtns).toHaveLength(1);

    // Click folder filters by folder_id.
    fireEvent.click(screen.getByText("postgres"));
    expect(onSelectFolder).toHaveBeenCalledWith("fld_1");

    // Create a new space under docs scope.
    fireEvent.click(screen.getByText("New Space"));
    fireEvent.change(screen.getByPlaceholderText("Space name"), { target: { value: "SRE" } });
    fireEvent.click(screen.getByText("Create"));
    await waitFor(() => {
      expect(onCreateSpace).toHaveBeenCalledWith({ data_scope: "docs", name: "SRE" });
    });
  });
});
