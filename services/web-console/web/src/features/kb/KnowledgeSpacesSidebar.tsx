import { useState } from "react";
import { Folder, FolderPlus, Pencil, Plus, Trash2 } from "lucide-react";
import { useI18n } from "../../i18n";
import type { KnowledgeFolderRecord, KnowledgeSpaceRecord } from "../../lib/types";

interface KnowledgeSpacesSidebarProps {
  scopes: string[];
  spaces: KnowledgeSpaceRecord[];
  folders: KnowledgeFolderRecord[];
  selectedSpaceId: string;
  selectedFolderId: string;
  canWrite: boolean;
  onSelectSpace: (spaceId: string) => void;
  onSelectFolder: (folderId: string) => void;
  onCreateSpace: (payload: { data_scope: string; name: string }) => Promise<void>;
  onUpdateSpace?: (
    spaceId: string,
    payload: {
      name: string;
      description?: string;
      default_sensitivity?: string;
      default_chunk_max_chars?: number | null;
      default_chunk_overlap_chars?: number | null;
    },
  ) => Promise<void>;
  onDeleteSpace: (spaceId: string) => Promise<void>;
  onCreateFolder: (spaceId: string, name: string, parentId: string | null) => Promise<void>;
  onRenameFolder: (spaceId: string, folderId: string, newName: string) => Promise<void>;
  onDeleteFolder: (spaceId: string, folderId: string) => Promise<void>;
}

export function KnowledgeSpacesSidebar({
  scopes,
  spaces,
  folders,
  selectedSpaceId,
  selectedFolderId,
  canWrite,
  onSelectSpace,
  onSelectFolder,
  onCreateSpace,
  onUpdateSpace,
  onDeleteSpace,
  onCreateFolder,
  onRenameFolder,
  onDeleteFolder,
}: KnowledgeSpacesSidebarProps) {
  const { t } = useI18n();
  const [creatingSpace, setCreatingSpace] = useState(false);
  const [newSpaceName, setNewSpaceName] = useState("");
  const [newSpaceScope, setNewSpaceScope] = useState(scopes[0] ?? "docs");
  const [editingSpaceId, setEditingSpaceId] = useState<string | null>(null);
  const [editSpaceName, setEditSpaceName] = useState("");
  const [editSpaceDesc, setEditSpaceDesc] = useState("");
  const [savingSpaceId, setSavingSpaceId] = useState<string | null>(null);

  const [creatingFolderParent, setCreatingFolderParent] = useState<string | null | undefined>(
    undefined,
  );
  const [newFolderName, setNewFolderName] = useState("");
  const [renamingFolderId, setRenamingFolderId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");

  const activeSpace = spaces.find((s) => s.space_id === selectedSpaceId) ?? null;

  const submitCreateSpace = async () => {
    const clean = newSpaceName.trim();
    if (!clean) return;
    await onCreateSpace({ data_scope: newSpaceScope || scopes[0] || "docs", name: clean });
    setNewSpaceName("");
    setCreatingSpace(false);
  };

  const submitEditSpace = async (space: KnowledgeSpaceRecord) => {
    const clean = editSpaceName.trim();
    if (!clean || !onUpdateSpace || savingSpaceId !== null) return;
    setSavingSpaceId(space.space_id);
    try {
      await onUpdateSpace(space.space_id, {
        name: clean,
        description: editSpaceDesc.trim(),
      });
      setEditingSpaceId((current) => (current === space.space_id ? null : current));
    } catch {
      // Keep edit form open with user's draft so they can retry.
    } finally {
      setSavingSpaceId(null);
    }
  };

  const submitCreateFolder = async () => {
    if (!selectedSpaceId || !newFolderName.trim()) return;
    await onCreateFolder(selectedSpaceId, newFolderName.trim(), creatingFolderParent ?? null);
    setNewFolderName("");
    setCreatingFolderParent(undefined);
  };

  const submitRenameFolder = async (folderId: string) => {
    if (!selectedSpaceId || !renameValue.trim()) return;
    await onRenameFolder(selectedSpaceId, folderId, renameValue.trim());
    setRenamingFolderId(null);
    setRenameValue("");
  };

  return (
    <aside className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs lg:w-64 lg:shrink-0">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-xs font-semibold tracking-wide text-slate-700 uppercase">
          {t("kb.spacesTitle")}
        </h2>
        {canWrite && (
          <button
            type="button"
            onClick={() => setCreatingSpace((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
          >
            <Plus className="h-3 w-3" />
            <span>{t("kb.newSpace")}</span>
          </button>
        )}
      </div>

      {creatingSpace && canWrite && (
        <div className="mt-2 space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-2.5">
          <select
            aria-label={t("kb.tableScope")}
            value={newSpaceScope}
            onChange={(e) => setNewSpaceScope(e.target.value)}
            className="block w-full rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
          >
            {scopes.map((sc) => (
              <option key={sc} value={sc}>
                {sc}
              </option>
            ))}
          </select>
          <input
            type="text"
            value={newSpaceName}
            onChange={(e) => setNewSpaceName(e.target.value)}
            placeholder={t("kb.spaceNamePlaceholder")}
            className="block w-full rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
          />
          <button
            type="button"
            onClick={() => void submitCreateSpace()}
            className="w-full rounded-lg bg-indigo-600 px-2 py-1 text-xs font-medium text-white hover:bg-indigo-500"
          >
            {t("kb.createSpaceSubmit")}
          </button>
        </div>
      )}

      <div className="mt-3 space-y-1">
        <button
          type="button"
          onClick={() => {
            onSelectSpace("");
            onSelectFolder("");
          }}
          className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-xs font-medium ${
            selectedSpaceId === ""
              ? "bg-indigo-50 text-indigo-700"
              : "text-slate-700 hover:bg-slate-50"
          }`}
        >
          <span>{t("kb.allSpaces")}</span>
        </button>

        {spaces.map((sp) => (
          <div
            key={sp.space_id}
            className={`flex items-center justify-between gap-1 rounded-lg px-2 py-1.5 text-xs ${
              selectedSpaceId === sp.space_id
                ? "bg-indigo-50 text-indigo-700"
                : "text-slate-700 hover:bg-slate-50"
            }`}
          >
            {editingSpaceId === sp.space_id ? (
              <div className="flex w-full flex-col gap-1 py-0.5">
                <input
                  type="text"
                  value={editSpaceName}
                  onChange={(e) => setEditSpaceName(e.target.value)}
                  placeholder={t("kb.spaceNamePlaceholder")}
                  className="w-full rounded border border-slate-300 bg-white px-1.5 py-1 text-xs text-slate-900"
                />
                <input
                  type="text"
                  value={editSpaceDesc}
                  onChange={(e) => setEditSpaceDesc(e.target.value)}
                  placeholder={t("kb.spaceDescPlaceholder")}
                  className="w-full rounded border border-slate-300 bg-white px-1.5 py-1 text-xs text-slate-900"
                />
                <div className="flex justify-end gap-1">
                  <button
                    type="button"
                    disabled={savingSpaceId !== null}
                    onClick={() => void submitEditSpace(sp)}
                    className="rounded bg-indigo-600 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
                  >
                    {t("kb.saveSpace")}
                  </button>
                  <button
                    type="button"
                    disabled={savingSpaceId !== null}
                    onClick={() => setEditingSpaceId(null)}
                    className="rounded border border-slate-200 bg-white px-2 py-0.5 text-[11px] text-slate-600 disabled:opacity-50"
                  >
                    ×
                  </button>
                </div>
              </div>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => {
                    onSelectSpace(sp.space_id);
                    onSelectFolder("");
                  }}
                  className="min-w-0 flex-1 truncate text-left font-medium"
                >
                  {sp.name}
                  <span className="ml-1.5 font-mono text-[10px] text-slate-400">
                    ({sp.data_scope})
                  </span>
                </button>
                <span className="font-mono text-[10px] text-slate-400">{sp.document_count}</span>
                {canWrite && onUpdateSpace && (
                  <button
                    type="button"
                    disabled={savingSpaceId !== null}
                    aria-label={t("kb.editSpace")}
                    onClick={() => {
                      setEditingSpaceId(sp.space_id);
                      setEditSpaceName(sp.name);
                      setEditSpaceDesc(sp.description ?? "");
                    }}
                    className="rounded p-0.5 text-slate-400 hover:text-indigo-600 disabled:opacity-40"
                  >
                    <Pencil className="h-3 w-3" />
                  </button>
                )}
                {canWrite && !sp.is_default && (
                  <button
                    type="button"
                    aria-label={t("kb.deleteSpace")}
                    onClick={() => void onDeleteSpace(sp.space_id)}
                    className="rounded p-0.5 text-slate-400 hover:text-rose-600"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                )}
              </>
            )}
          </div>
        ))}
      </div>

      {activeSpace && (
        <div className="mt-4 border-t border-slate-100 pt-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-slate-600">{t("kb.foldersTitle")}</span>
            {canWrite && (
              <button
                type="button"
                onClick={() => setCreatingFolderParent(null)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-0.5 text-[11px] text-slate-700 hover:bg-slate-50"
              >
                <FolderPlus className="h-3 w-3" />
                <span>{t("kb.newFolder")}</span>
              </button>
            )}
          </div>

          {creatingFolderParent !== undefined && canWrite && (
            <div className="mt-2 flex items-center gap-1.5">
              <input
                type="text"
                value={newFolderName}
                onChange={(e) => setNewFolderName(e.target.value)}
                placeholder={t("kb.folderNamePlaceholder")}
                className="min-w-0 flex-1 rounded-lg border border-slate-300 px-2 py-1 text-xs text-slate-900"
              />
              <button
                type="button"
                onClick={() => void submitCreateFolder()}
                className="rounded-lg bg-indigo-600 px-2 py-1 text-xs font-medium text-white hover:bg-indigo-500"
              >
                {t("kb.createSpaceSubmit")}
              </button>
            </div>
          )}

          <div className="mt-2 space-y-1">
            <button
              type="button"
              onClick={() => onSelectFolder("")}
              className={`flex w-full items-center gap-1.5 rounded-lg px-2 py-1 text-left text-xs ${
                selectedFolderId === ""
                  ? "bg-slate-100 font-semibold text-slate-900"
                  : "text-slate-600 hover:bg-slate-50"
              }`}
            >
              <span>{t("kb.allFolders")}</span>
            </button>

            {folders.map((fld) => (
              <div
                key={fld.folder_id}
                style={{ paddingLeft: `${Math.max(0, fld.depth - 1) * 12 + 8}px` }}
                className={`flex items-center justify-between gap-1 rounded-lg py-1 pr-1.5 text-xs ${
                  selectedFolderId === fld.folder_id
                    ? "bg-indigo-50 font-semibold text-indigo-700"
                    : "text-slate-700 hover:bg-slate-50"
                }`}
              >
                {renamingFolderId === fld.folder_id ? (
                  <div className="flex min-w-0 flex-1 items-center gap-1">
                    <input
                      type="text"
                      value={renameValue}
                      onChange={(e) => setRenameValue(e.target.value)}
                      className="min-w-0 flex-1 rounded border border-slate-300 bg-white px-1.5 py-0.5 text-xs text-slate-900"
                    />
                    <button
                      type="button"
                      onClick={() => void submitRenameFolder(fld.folder_id)}
                      className="rounded bg-indigo-600 px-1.5 py-0.5 text-[10px] text-white"
                    >
                      OK
                    </button>
                  </div>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => onSelectFolder(fld.folder_id)}
                      className="flex min-w-0 flex-1 items-center gap-1.5 truncate text-left"
                    >
                      <Folder className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span className="truncate">{fld.name}</span>
                    </button>
                    <span className="font-mono text-[10px] text-slate-400">
                      {fld.document_count}
                    </span>
                    {canWrite && (
                      <div className="inline-flex items-center gap-0.5">
                        {fld.depth < 5 && (
                          <button
                            type="button"
                            aria-label={t("kb.newFolder")}
                            onClick={() => setCreatingFolderParent(fld.folder_id)}
                            className="rounded p-0.5 text-slate-400 hover:text-indigo-600"
                          >
                            <Plus className="h-3 w-3" />
                          </button>
                        )}
                        <button
                          type="button"
                          aria-label={t("kb.renameFolder")}
                          onClick={() => {
                            setRenamingFolderId(fld.folder_id);
                            setRenameValue(fld.name);
                          }}
                          className="rounded p-0.5 text-slate-400 hover:text-slate-700"
                        >
                          <Pencil className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          aria-label={t("kb.deleteFolder")}
                          onClick={() => void onDeleteFolder(selectedSpaceId, fld.folder_id)}
                          className="rounded p-0.5 text-slate-400 hover:text-rose-600"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    )}
                  </>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </aside>
  );
}
