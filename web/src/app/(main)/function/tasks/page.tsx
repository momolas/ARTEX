"use client";

import * as React from "react";

import { ArchiveIcon, PauseIcon, PlayIcon, SearchIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { TablePagination } from "@/components/table-pagination";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { setVisibleInterval } from "@/lib/polling";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { DeleteTaskOptions, Task, TaskCategory, TaskStatus } from "@/lib/types";
import { useActiveCompanyID } from "@/stores/company/company-store";

import { CategoryManagementSheet } from "./_components/category-management-sheet";
import { CreateTaskSheet } from "./_components/create-task-sheet";
import { TaskArchivesPanel } from "./_components/task-archives-panel";
import { BulkDeleteTasksDialog, ConcurrencySettingsDialog, MoveTasksCategoryDialog } from "./_components/task-dialogs";
import {
  ARCHIVABLE_STATUSES,
  compareTasks,
  type DeleteCounts,
  deleteDetails,
  deleteSummary,
  POLL_MS,
  STATUS_OPTIONS,
  TASK_FILTER_PREFERENCE_KEY,
  TASK_SORT_FIELDS,
  TASK_SORT_PREFERENCE_KEY,
  type TaskSortField,
  taskControlAction,
  taskIsPinned,
  UNCATEGORIZED_VALUE,
} from "./_components/task-helpers";
import { ArchiveConfirmDialog, SortableTaskHead, TaskRow } from "./_components/task-row";
import { bulkControlling, initTasksPageState, moveTaskCategory, tasksPageReducer } from "./_state/tasks-page.reducer";

export default function TasksPage() {
  // The sidebar's company switcher: the server returns only the tasks scoped to it.
  const companyId = useActiveCompanyID();
  const [activeTab, setActiveTab] = useQueryState("tab", "current", ["current", "archived"]);
  const [state, dispatch] = React.useReducer(tasksPageReducer, undefined, () =>
    initTasksPageState(Math.floor(Date.now() / 1000)),
  );
  const { tasks, nowSec, selectedIds } = state;
  const { items: categories, loaded: categoriesLoaded } = state.categories;
  const { query, status: statusFilter, category: categoryFilter, hydrated: filtersHydrated } = state.filters;
  const { page, size: pageSize } = state.pagination;
  const batchControlling = bulkControlling(state.bulk);
  const movingCategory = state.bulk.moveCategory.pending;
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    TASK_SORT_PREFERENCE_KEY,
    TASK_SORT_FIELDS,
    "id",
    "desc",
  );
  const { field: sortField, direction: sortDirection } = sortPreference;

  React.useEffect(() => {
    const raw = getLocalStorageValue(TASK_FILTER_PREFERENCE_KEY);
    let status: TaskStatus | "all" | undefined;
    let category: string | undefined;
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { status?: unknown; category?: unknown };
        if (parsed.status === "all" || STATUS_OPTIONS.some((option) => option.value === parsed.status)) {
          status = parsed.status as TaskStatus | "all";
        }
        if (
          typeof parsed.category === "string" &&
          (parsed.category === "all" || parsed.category === UNCATEGORIZED_VALUE || /^\d+$/.test(parsed.category))
        ) {
          category = parsed.category;
        }
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    dispatch({ type: "filtersHydrated", status, category });
  }, []);

  React.useEffect(() => {
    if (!filtersHydrated) return;
    setLocalStorageValue(
      TASK_FILTER_PREFERENCE_KEY,
      JSON.stringify({ status: statusFilter, category: categoryFilter }),
    );
  }, [categoryFilter, filtersHydrated, statusFilter]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks.filter((t) => {
      if (statusFilter !== "all" && t.status !== statusFilter) return false;
      if (categoryFilter === UNCATEGORIZED_VALUE && t.category_id != null) return false;
      if (
        categoryFilter !== "all" &&
        categoryFilter !== UNCATEGORIZED_VALUE &&
        String(t.category_id) !== categoryFilter
      )
        return false;
      if (!q) return true;
      return (
        (t.name ?? "").toLowerCase().includes(q) ||
        (t.category_name ?? "").toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.goal.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q)
      );
    });
  }, [tasks, query, statusFilter, categoryFilter]);

  const sortNowSec = sortField === "duration" ? nowSec : 0;
  const ordered = React.useMemo(() => {
    return [...filtered].sort((left, right) => compareTasks(left, right, sortField, sortDirection, sortNowSec));
  }, [filtered, sortDirection, sortField, sortNowSec]);

  const sortTasksBy = React.useCallback(
    (field: TaskSortField) => {
      setSortPreference((current) => {
        if (current.field !== field) return { field, direction: "desc" };
        return { field, direction: current.direction === "asc" ? "desc" : "asc" };
      });
    },
    [setSortPreference],
  );

  // reset to page 1 whenever filters or ordering change
  // biome-ignore lint/correctness/useExhaustiveDependencies: both filters intentionally reset pagination.
  React.useEffect(() => {
    dispatch({ type: "pagination/pageChanged", page: 1 });
  }, [query, statusFilter, categoryFilter, sortField, sortDirection]);

  const paginated = React.useMemo(
    () => ordered.slice((page - 1) * pageSize, page * pageSize),
    [ordered, page, pageSize],
  );

  // Multi-select delete: the selection survives paging/filter changes and only shrinks when a task truly disappears (deleted or no longer returned by the backend).
  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    dispatch({ type: "taskSelectionToggled", id, checked });
  }, []);

  const pageIds = React.useMemo(() => paginated.map((t) => t.id), [paginated]);
  const pageSelectedCount = React.useMemo(
    () => pageIds.filter((id) => selectedIds.has(id)).length,
    [pageIds, selectedIds],
  );
  let headerChecked: boolean | "indeterminate" = false;
  if (pageIds.length > 0 && pageSelectedCount === pageIds.length) {
    headerChecked = true;
  } else if (pageSelectedCount > 0) {
    headerChecked = "indeterminate";
  }

  const toggleSelectedPage = React.useCallback(
    (checked: boolean) => {
      dispatch({ type: "pageSelectionToggled", ids: pageIds, checked });
    },
    [pageIds],
  );

  // lastRef holds the previous poll's serialized payload: the list is re-fetched every
  // POLL_MS but usually comes back unchanged, and setTasks on an identical payload would
  // re-render the whole page for nothing. Bail out when it matches.
  const lastRef = React.useRef<string>("");

  const load = React.useCallback(() => {
    api
      .tasks(companyId)
      .then((r) => {
        const next = r.tasks.map((t) => (t.id === r.active ? { ...t, active: true } : t));
        const sig = JSON.stringify(next);
        if (sig === lastRef.current) return;
        lastRef.current = sig;
        dispatch({ type: "tasksLoaded", tasks: next });
      })
      .catch(() => {
        // Polling is best-effort; the next interval retries automatically.
      });
  }, [companyId]);

  const loadCategories = React.useCallback(() => {
    api
      .taskCategories()
      .then((next) => {
        dispatch({ type: "categoriesLoaded", categories: next });
      })
      .catch(() => {
        // Category management remains retryable without blocking the task list.
      });
  }, []);

  React.useEffect(() => {
    load();
    loadCategories();
    const stopPolling = setVisibleInterval(load, POLL_MS);
    return stopPolling;
  }, [load, loadCategories]);

  const refreshCategoriesAndTasks = React.useCallback(() => {
    lastRef.current = "";
    loadCategories();
    load();
  }, [load, loadCategories]);

  const applyTaskCategoryMove = React.useCallback(
    (taskID: string, category: TaskCategory | null) => {
      // The reducer applies the move to the latest list; the poll signature is taken from this render's list.
      dispatch({ type: "taskCategoryMoved", taskID, category });
      lastRef.current = JSON.stringify(moveTaskCategory(tasks, taskID, category));
      loadCategories();
    },
    [loadCategories, tasks],
  );

  React.useEffect(() => {
    if (!categoriesLoaded) return;
    if (categoryFilter === "all" || categoryFilter === UNCATEGORIZED_VALUE) return;
    if (!categories.some((category) => String(category.id) === categoryFilter)) {
      dispatch({ type: "filtersChanged", patch: { category: "all" } });
    }
  }, [categories, categoriesLoaded, categoryFilter]);

  // Only tick every second when there really is a running task — otherwise "duration" is static, and an idle tick would
  // re-render the whole table for nothing.
  const hasRunning = React.useMemo(() => tasks.some((t) => t.status === "running"), [tasks]);

  // tick every second so running tasks' duration counts up live.
  React.useEffect(() => {
    if (!hasRunning) return;
    dispatch({ type: "clockTicked", nowSec: Math.floor(Date.now() / 1000) });
    const i = setInterval(() => dispatch({ type: "clockTicked", nowSec: Math.floor(Date.now() / 1000) }), 1000);
    return () => clearInterval(i);
  }, [hasRunning]);

  const deleteTask = React.useCallback(
    async (id: string, options: DeleteTaskOptions) => {
      try {
        const result = await api.deleteTask(id, options);
        if (result.cleanup_warning) {
          toast.warning(
            t("{summary}; some external data cleanup did not finish: {warning}", {
              summary: deleteSummary(result),
              warning: result.cleanup_warning,
            }),
          );
        } else {
          toast.success(deleteSummary(result));
        }
        load();
      } catch (e) {
        toast.error(t("Delete failed: {error}", { error: (e as Error).message }));
        throw e;
      }
    },
    [load],
  );

  // controlTask is the inline pause/resume: bulk goes through controlTasksBatch, a single row uses the single-task endpoint, saving the
  // "check first, then click bulk" detour. Clearing lastRef lets the next poll be accepted even with an identical payload; otherwise the state
  // write-back would be swallowed by dedup and the button would look unresponsive.
  const controlTask = React.useCallback(
    async (id: string, action: "pause" | "resume") => {
      try {
        const result = await api.controlTask(id, action);
        toast.success(
          action === "pause"
            ? t("Task #{id} paused", { id })
            : result.queued
              ? t("Task #{id} resumed, queued", { id })
              : t("Task #{id} resumed", { id }),
        );
      } catch (e) {
        toast.error(
          action === "pause"
            ? t("Pause failed: {error}", { error: (e as Error).message })
            : t("Resume failed: {error}", { error: (e as Error).message }),
        );
      } finally {
        // Refresh regardless of outcome: failures usually mean the state changed, and re-fetching restores the right button shape.
        lastRef.current = "";
        load();
      }
    },
    [load],
  );

  const renameTask = React.useCallback(
    async (task: Task, name: string) => {
      try {
        await api.renameTask(task.id, name);
        toast.success(t("Task #{id} renamed", { id: task.id }));
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(t("Rename failed: {error}", { error: (error as Error).message }));
        throw error;
      }
    },
    [load],
  );

  const toggleTaskPinned = React.useCallback(
    async (task: Task) => {
      const pinned = taskIsPinned(task);
      try {
        await api.pinTask(task.id, !pinned);
        toast.success(pinned ? t("Task #{id} unpinned", { id: task.id }) : t("Task #{id} pinned", { id: task.id }));
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(
          pinned
            ? t("Unpin failed: {error}", { error: (error as Error).message })
            : t("Pin failed: {error}", { error: (error as Error).message }),
        );
        throw error;
      }
    },
    [load],
  );

  const queueTaskArchive = React.useCallback(
    async (task: Task) => {
      try {
        await api.archiveTask(task.id);
        toast.success(t("Task #{id} queued for archiving", { id: task.id }));
        setActiveTab("archived");
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(t("Archive failed: {error}", { error: (error as Error).message }));
        throw error;
      }
    },
    [load, setActiveTab],
  );

  // deleteTasks deletes the selected tasks one by one: the backend has no batch endpoint, and each delete cascades into cleaning assets/traffic/files,
  // so they run serially to avoid overwhelming the backend at once; successes leave the selection, failures stay for retry.
  const deleteTasks = React.useCallback(
    async (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => {
      const total: DeleteCounts = {
        assets_deleted: 0,
        assets_detached: 0,
        traffic_deleted: 0,
        files_deleted: false,
        findings_deleted: 0,
        llm_records_deleted: 0,
      };
      const deleted: string[] = [];
      const failed: { id: string; message: string }[] = [];
      const warnings: string[] = [];

      for (const id of ids) {
        try {
          const r = await api.deleteTask(id, options);
          total.assets_deleted += r.assets_deleted;
          total.assets_detached += r.assets_detached;
          total.traffic_deleted += r.traffic_deleted;
          total.files_deleted = total.files_deleted || r.files_deleted;
          total.findings_deleted += r.findings_deleted;
          total.llm_records_deleted += r.llm_records_deleted;
          if (r.cleanup_warning) warnings.push(`#${id}: ${r.cleanup_warning}`);
          deleted.push(id);
        } catch (e) {
          failed.push({ id, message: (e as Error).message });
        }
        onProgress(deleted.length + failed.length);
      }

      if (deleted.length > 0) {
        dispatch({ type: "tasksDeselected", ids: deleted });
        const details = deleteDetails(total);
        const summary =
          details.length > 0
            ? t("Deleted {count} tasks ({details})", { count: deleted.length, details: details.join(", ") })
            : t("Deleted {count} tasks", { count: deleted.length });
        if (warnings.length > 0) {
          toast.warning(
            t("{summary}; some external data cleanup did not finish: {warning}", {
              summary,
              warning: warnings.join("; "),
            }),
          );
        } else {
          toast.success(summary);
        }
      }
      if (failed.length > 0) {
        const head = failed
          .slice(0, 3)
          .map((f) => `#${f.id} (${f.message})`)
          .join("; ");
        toast.error(
          failed.length > 3
            ? t("{count} tasks failed to delete: {details} and more", { count: failed.length, details: head })
            : t("{count} tasks failed to delete: {details}", { count: failed.length, details: head }),
        );
      }
      load();
    },
    [load],
  );

  const selectedTasks = React.useMemo(() => tasks.filter((task) => selectedIds.has(task.id)), [tasks, selectedIds]);
  const pausableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "pause").map((task) => task.id),
    [selectedTasks],
  );
  const resumableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "resume").map((task) => task.id),
    [selectedTasks],
  );
  const archivableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => ARCHIVABLE_STATUSES.has(task.status) && !task.queued).map((task) => task.id),
    [selectedTasks],
  );

  const archiveSelectedTasks = React.useCallback(async () => {
    if (archivableTaskIDs.length === 0) return;
    const result = await api.archiveTasks(archivableTaskIDs);
    const succeeded = result.items.filter((item) => item.ok);
    const failed = result.items.filter((item) => !item.ok);
    if (succeeded.length > 0) toast.success(t("Queued {count} tasks for archiving", { count: succeeded.length }));
    if (failed.length > 0) {
      toast.error(
        t("{count} tasks could not be archived: {details}", {
          count: failed.length,
          details: failed
            .slice(0, 3)
            .map((item) => `#${item.id} (${item.error || t("state changed")})`)
            .join("; "),
        }),
      );
    }
    dispatch({ type: "selection/cleared" });
    setActiveTab("archived");
    lastRef.current = "";
    load();
  }, [archivableTaskIDs, load, setActiveTab]);

  const controlSelectedTasks = React.useCallback(
    async (action: "pause" | "resume", ids: string[]) => {
      if (ids.length === 0 || batchControlling) return;
      if (ids.length > 100) {
        toast.error(t("You can control at most 100 tasks at once"));
        return;
      }
      dispatch({ type: "request/started", key: action });
      try {
        const result = await api.controlTasksBatch(ids, action);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        if (succeeded.length > 0) {
          toast.success(
            action === "pause"
              ? t("Paused {count} tasks", { count: succeeded.length })
              : succeeded.some((item) => item.queued)
                ? t("Resumed {count} tasks, some tasks were queued", { count: succeeded.length })
                : t("Resumed {count} tasks", { count: succeeded.length }),
          );
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) => `#${item.id} (${item.error || t("state changed")})`)
            .join("; ");
          toast.error(
            failed.length > 3
              ? t("{count} tasks failed: {details} and more", { count: failed.length, details })
              : t("{count} tasks failed: {details}", { count: failed.length, details }),
          );
        }
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(
          action === "pause"
            ? t("Bulk pause failed: {error}", { error: (error as Error).message })
            : t("Bulk resume failed: {error}", { error: (error as Error).message }),
        );
      } finally {
        dispatch({ type: "request/finished", key: action });
      }
    },
    [batchControlling, load],
  );

  // The backend writes the whole batch's category changes in one transaction, so the only failures can be tasks deleted after being checked.
  const moveSelectedTasksCategory = React.useCallback(
    async (categoryID?: number) => {
      const ids = [...selectedIds];
      if (ids.length === 0 || movingCategory) return;
      if (ids.length > 100) {
        toast.error(t("You can change the category of at most 100 tasks at once"));
        return;
      }
      dispatch({ type: "request/started", key: "moveCategory" });
      try {
        const result = await api.updateTasksCategory(ids, categoryID);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        const target = result.category?.name ?? t("Uncategorized");
        if (succeeded.length > 0) {
          toast.success(t('Moved {count} tasks to "{target}"', { count: succeeded.length, target }));
          dispatch({ type: "selection/cleared" });
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) => `#${item.id} (${item.error || t("task no longer exists")})`)
            .join("; ");
          toast.error(
            failed.length > 3
              ? t("{count} tasks could not be moved: {details} and more", { count: failed.length, details })
              : t("{count} tasks could not be moved: {details}", { count: failed.length, details }),
          );
        }
        refreshCategoriesAndTasks();
      } catch (error) {
        toast.error(t("Failed to change category: {error}", { error: (error as Error).message }));
      } finally {
        dispatch({ type: "request/finished", key: "moveCategory" });
      }
    },
    [movingCategory, refreshCategoriesAndTasks, selectedIds],
  );

  return (
    <Tabs value={activeTab} onValueChange={setActiveTab} className="gap-4">
      <TabsList className="mx-4 lg:mx-6">
        <TabsTrigger value="current">{t("Current tasks")}</TabsTrigger>
        <TabsTrigger value="archived">{t("Archived")}</TabsTrigger>
      </TabsList>
      <TabsContent value="current">
        <Card>
          <CardContent className="flex flex-col gap-4 px-0 pt-6">
            <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
              <div className="relative w-full sm:max-w-xs">
                <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  placeholder={t("Search description / goal / ID")}
                  value={query}
                  onChange={(e) => dispatch({ type: "filtersChanged", patch: { query: e.target.value } })}
                  className="pl-8"
                />
                {query && (
                  <button
                    type="button"
                    onClick={() => dispatch({ type: "filtersChanged", patch: { query: "" } })}
                    aria-label={t("Clear search")}
                    className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    <XIcon className="size-4" />
                  </button>
                )}
              </div>
              <Select
                value={statusFilter}
                onValueChange={(v) => dispatch({ type: "filtersChanged", patch: { status: v as TaskStatus | "all" } })}
              >
                <SelectTrigger className="w-36">
                  <SelectValue placeholder={t("Status")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="all">{t("All statuses")}</SelectItem>
                    {STATUS_OPTIONS.map((s) => (
                      <SelectItem key={s.value} value={s.value}>
                        {s.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <Select
                value={categoryFilter}
                onValueChange={(category) => dispatch({ type: "filtersChanged", patch: { category } })}
              >
                <SelectTrigger className="w-40">
                  <SelectValue placeholder={t("Task category")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="all">{t("All categories")}</SelectItem>
                    <SelectItem value={UNCATEGORIZED_VALUE}>{t("Uncategorized")}</SelectItem>
                    {categories.map((category) => (
                      <SelectItem key={category.id} value={String(category.id)}>
                        {category.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
              <span className="text-muted-foreground text-xs tabular-nums">
                {t("{shown}/{total} tasks", { shown: filtered.length, total: tasks.length })}
              </span>
              {selectedIds.size > 0 && (
                <>
                  <span className="text-xs tabular-nums">{t("{count} selected", { count: selectedIds.size })}</span>
                  <Button size="sm" variant="ghost" onClick={() => dispatch({ type: "selection/cleared" })}>
                    {t("Clear selection")}
                  </Button>
                  {pausableTaskIDs.length > 0 && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={batchControlling !== null}
                      onClick={() => void controlSelectedTasks("pause", pausableTaskIDs)}
                    >
                      {batchControlling === "pause" ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <PauseIcon data-icon="inline-start" />
                      )}
                      {t("Pause {count}", { count: pausableTaskIDs.length })}
                    </Button>
                  )}
                  {resumableTaskIDs.length > 0 && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={batchControlling !== null}
                      onClick={() => void controlSelectedTasks("resume", resumableTaskIDs)}
                    >
                      {batchControlling === "resume" ? (
                        <Spinner data-icon="inline-start" />
                      ) : (
                        <PlayIcon data-icon="inline-start" />
                      )}
                      {t("Resume {count}", { count: resumableTaskIDs.length })}
                    </Button>
                  )}
                  {archivableTaskIDs.length > 0 && (
                    <ArchiveConfirmDialog
                      count={archivableTaskIDs.length}
                      onConfirm={archiveSelectedTasks}
                      trigger={
                        <Button size="sm" variant="outline">
                          <ArchiveIcon data-icon="inline-start" />
                          {t("Archive {count}", { count: archivableTaskIDs.length })}
                        </Button>
                      }
                    />
                  )}
                  <MoveTasksCategoryDialog
                    categories={categories}
                    count={selectedIds.size}
                    moving={movingCategory}
                    onMove={moveSelectedTasksCategory}
                  />
                  <BulkDeleteTasksDialog ids={[...selectedIds]} onDelete={deleteTasks} />
                </>
              )}
              <ConcurrencySettingsDialog />
              <CategoryManagementSheet
                categories={categories}
                tasks={tasks}
                onChanged={refreshCategoriesAndTasks}
                onTaskMoved={applyTaskCategoryMove}
              />
              <CreateTaskSheet
                tasks={tasks}
                categories={categories}
                onCreated={refreshCategoriesAndTasks}
                onCategoriesChanged={refreshCategoriesAndTasks}
              />
            </div>

            {tasks.length === 0 ? (
              <div className="mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-muted-foreground text-sm lg:mx-6">
                {t('No tasks yet. Click "New task" at the top right to start.')}
              </div>
            ) : filtered.length === 0 ? (
              <div className="mx-4 flex items-center justify-center rounded-lg border border-dashed py-20 text-muted-foreground text-sm lg:mx-6">
                {t("No matching tasks.")}
              </div>
            ) : (
              <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
                <TableHeader className="[&_tr]:border-t">
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox
                        checked={headerChecked}
                        onCheckedChange={(checked) => toggleSelectedPage(checked === true)}
                        aria-label={t("Select all tasks on this page")}
                      />
                    </TableHead>
                    <SortableTaskHead
                      field="id"
                      label="ID"
                      activeField={sortField}
                      direction={sortDirection}
                      className="font-mono"
                      onSort={sortTasksBy}
                    />
                    <TableHead>{t("Name")}</TableHead>
                    <TableHead>{t("Description")}</TableHead>
                    <TableHead>{t("Goal")}</TableHead>
                    <SortableTaskHead
                      field="status"
                      label={t("Status")}
                      activeField={sortField}
                      direction={sortDirection}
                      onSort={sortTasksBy}
                    />
                    <TableHead className="text-center">{t("Goal progress")}</TableHead>
                    <TableHead className="text-center" title={t("Critical / High / Medium / Low")}>
                      {t("Findings")} <span className="font-normal text-muted-foreground">{t("C/H/M/L")}</span>
                    </TableHead>
                    <TableHead className="text-center">{t("Running workers")}</TableHead>
                    <SortableTaskHead
                      field="created"
                      label={t("Created at")}
                      activeField={sortField}
                      direction={sortDirection}
                      align="right"
                      onSort={sortTasksBy}
                    />
                    <SortableTaskHead
                      field="duration"
                      label={t("Duration")}
                      activeField={sortField}
                      direction={sortDirection}
                      align="right"
                      onSort={sortTasksBy}
                    />
                    <TableHead className="text-right">{t("Token")}</TableHead>
                    <TableHead className="sticky right-0 z-10 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))]">
                      {t("Actions")}
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {paginated.map((task) => (
                    <TaskRow
                      key={task.id}
                      task={task}
                      // only running tasks consume nowSec; other rows get 0 — with unchanged props, memo blocks the per-second tick's
                      // whole-table re-render and only the running rows advance their duration.
                      nowSec={task.status === "running" ? nowSec : 0}
                      onDelete={deleteTask}
                      onControl={controlTask}
                      onRename={renameTask}
                      onTogglePinned={toggleTaskPinned}
                      onArchive={queueTaskArchive}
                      selected={selectedIds.has(task.id)}
                      onSelectedChange={toggleSelected}
                    />
                  ))}
                </TableBody>
              </Table>
            )}
            <TablePagination
              page={page}
              pageSize={pageSize}
              total={filtered.length}
              onPageChange={(nextPage) => dispatch({ type: "pagination/pageChanged", page: nextPage })}
              onPageSizeChange={(nextPageSize) => dispatch({ type: "pagination/sizeChanged", size: nextPageSize })}
            />
          </CardContent>
        </Card>
      </TabsContent>
      <TabsContent value="archived">
        <TaskArchivesPanel onChanged={load} />
      </TabsContent>
    </Tabs>
  );
}
