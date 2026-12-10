"use client";

import * as React from "react";

import Link from "next/link";

import {
  DndContext,
  type DragEndEvent,
  DragOverlay,
  type DragStartEvent,
  KeyboardSensor,
  PointerSensor,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from "@dnd-kit/core";
import { GripVerticalIcon, PlusIcon, SaveIcon, TagsIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from "@/components/ui/item";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Task, TaskCategory } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  type CategoryManagementView,
  categoryManagementSheetReducer,
  initialCategoryManagementSheetState,
} from "../_state/category-management-sheet.reducer";

export function CategoryDropTarget({
  value,
  name,
  count,
  selected,
  disabled,
  onSelect,
}: {
  value: string;
  name: string;
  count: number;
  selected: boolean;
  disabled: boolean;
  onSelect: () => void;
}) {
  const { isOver, setNodeRef } = useDroppable({ id: `category:${value}`, disabled });

  return (
    <button
      ref={setNodeRef}
      type="button"
      className={cn(
        "min-w-0 rounded-md border border-transparent px-2.5 py-2 text-left transition-colors",
        selected ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
        isOver && "border-primary bg-primary/10 text-foreground",
      )}
      onClick={onSelect}
    >
      <span className="block truncate font-medium text-sm">{name}</span>
      <span className="block truncate text-muted-foreground text-xs">
        {isOver ? t("Release to move") : t("{count} tasks", { count })}
      </span>
    </button>
  );
}

export function DraggableCategoryTask({ task, disabled, moving }: { task: Task; disabled: boolean; moving: boolean }) {
  const { attributes, isDragging, listeners, setNodeRef } = useDraggable({
    id: `task:${task.id}`,
    disabled,
  });

  return (
    <Item ref={setNodeRef} variant="outline" size="sm" className={cn(isDragging && "opacity-40")}>
      <ItemMedia className="group-has-data-[slot=item-description]/item:translate-y-0 group-has-data-[slot=item-description]/item:self-center">
        {moving ? (
          <Spinner />
        ) : (
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            className="cursor-grab touch-none active:cursor-grabbing"
            disabled={disabled}
            {...listeners}
            {...attributes}
            aria-label={t("Drag task #{id}", { id: task.id })}
            title={t("Drag task")}
          >
            <GripVerticalIcon />
          </Button>
        )}
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0">
          <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`} className="truncate hover:underline">
            {task.name?.trim() || task.description || t("Task #{id}", { id: task.id })}
          </Link>
        </ItemTitle>
        <ItemDescription className="line-clamp-1">
          #{task.id} · {task.description}
        </ItemDescription>
      </ItemContent>
      <ItemActions>
        <StatusBadge domain="task" value={task.status} />
      </ItemActions>
    </Item>
  );
}

export function CategoryTaskDragPreview({ task }: { task: Task }) {
  return (
    <Item variant="outline" size="sm" className="w-80 bg-background shadow-lg">
      <ItemMedia className="group-has-data-[slot=item-description]/item:translate-y-0 group-has-data-[slot=item-description]/item:self-center">
        <GripVerticalIcon className="size-4 text-muted-foreground" />
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0 truncate">
          {task.name?.trim() || task.description || t("Task #{id}", { id: task.id })}
        </ItemTitle>
        <ItemDescription className="line-clamp-1">#{task.id}</ItemDescription>
      </ItemContent>
    </Item>
  );
}

export function CategoryManagementSheet({
  categories,
  tasks,
  onChanged,
  onTaskMoved,
}: {
  categories: TaskCategory[];
  tasks: Task[];
  onChanged: () => void;
  onTaskMoved: (taskID: string, category: TaskCategory | null) => void;
}) {
  const [state, dispatch] = React.useReducer(categoryManagementSheetReducer, initialCategoryManagementSheetState);
  const { open, deleteDialogOpen: deleteOpen } = state;
  const { view: selectedView, draftName } = state.editor;
  const { pending: saving } = state.requests.save;
  const { pending: deleting } = state.requests.delete;
  const { movingTaskID, activeTaskID } = state.drag;
  const selectView = (view: CategoryManagementView, name: string) =>
    dispatch({ type: "viewSelected", view, draftName: name });
  const wasOpen = React.useRef(false);
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor),
  );

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      const first = categories[0];
      if (first) {
        dispatch({ type: "viewSelected", view: first.id, draftName: first.name });
      } else if (tasks.some((task) => task.category_id == null)) {
        dispatch({ type: "viewSelected", view: "uncategorized", draftName: "" });
      } else {
        dispatch({ type: "viewSelected", view: "new", draftName: "" });
      }
    }
    wasOpen.current = open;
  }, [categories, open, tasks]);

  const selectedCategory = React.useMemo(
    () =>
      typeof selectedView === "number" ? (categories.find((category) => category.id === selectedView) ?? null) : null,
    [categories, selectedView],
  );

  const uncategorizedCount = React.useMemo(() => tasks.filter((task) => task.category_id == null).length, [tasks]);

  const visibleTasks = React.useMemo(() => {
    if (selectedView === "uncategorized") return tasks.filter((task) => task.category_id == null);
    if (typeof selectedView === "number") return tasks.filter((task) => task.category_id === selectedView);
    return [];
  }, [selectedView, tasks]);

  const activeTask = React.useMemo(() => tasks.find((task) => task.id === activeTaskID) ?? null, [activeTaskID, tasks]);

  const selectCategory = (category: TaskCategory) => {
    selectView(category.id, category.name);
  };

  const selectUncategorized = () => {
    selectView("uncategorized", "");
  };

  const startNew = () => {
    selectView("new", "");
  };

  async function saveCategory() {
    const name = draftName.trim();
    if (!name || saving || selectedView === "uncategorized") return;
    dispatch({ type: "request/started", key: "save" });
    try {
      if (selectedView === "new") {
        const created = await api.createTaskCategory(name);
        selectView(created.id, created.name);
        toast.success(t("Category created"));
      } else {
        const updated = await api.renameTaskCategory(selectedView, name);
        dispatch({ type: "draftNameChanged", draftName: updated.name });
        toast.success(t("Category updated"));
      }
      onChanged();
    } catch (error) {
      toast.error(
        selectedView === "new"
          ? t("Failed to create category: {error}", { error: (error as Error).message })
          : t("Failed to update category: {error}", { error: (error as Error).message }),
      );
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  }

  async function deleteCategory() {
    if (!selectedCategory || deleting) return;
    const deletedID = selectedCategory.id;
    dispatch({ type: "request/started", key: "delete" });
    try {
      await api.deleteTaskCategory(deletedID);
      const next = categories.find((category) => category.id !== deletedID);
      if (next) selectCategory(next);
      else selectUncategorized();
      toast.success(t("Category deleted; its tasks moved to Uncategorized"));
      dispatch({ type: "deleteDialogOpenChanged", open: false });
      onChanged();
    } catch (error) {
      toast.error(t("Failed to delete category: {error}", { error: (error as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "delete" });
    }
  }

  async function moveTask(task: Task, destination: string) {
    if (movingTaskID) return;
    const category =
      destination === "uncategorized" ? null : (categories.find((item) => item.id === Number(destination)) ?? null);
    if (destination !== "uncategorized" && !category) {
      toast.error(t("Target category does not exist; refresh and try again"));
      return;
    }
    if (task.category_id === category?.id || (task.category_id == null && category == null)) return;

    dispatch({ type: "dragChanged", patch: { movingTaskID: task.id } });
    try {
      await api.updateTaskCategory(task.id, category?.id);
      onTaskMoved(task.id, category);
      toast.success(
        t('Task #{id} moved to "{category}"', { id: task.id, category: category?.name ?? t("Uncategorized") }),
      );
    } catch (error) {
      toast.error(t("Failed to move task: {error}", { error: (error as Error).message }));
    } finally {
      dispatch({ type: "dragChanged", patch: { movingTaskID: null } });
    }
  }

  function handleDragStart(event: DragStartEvent) {
    const id = String(event.active.id);
    const activeTaskID = id.startsWith("task:") ? id.slice("task:".length) : null;
    dispatch({ type: "dragChanged", patch: { activeTaskID } });
  }

  function handleDragEnd(event: DragEndEvent) {
    const activeID = String(event.active.id);
    const taskID = activeID.startsWith("task:") ? activeID.slice("task:".length) : null;
    dispatch({ type: "dragChanged", patch: { activeTaskID: null } });
    if (!taskID || !event.over) return;
    const destination = String(event.over.id);
    if (!destination.startsWith("category:")) return;
    const task = tasks.find((item) => item.id === taskID);
    if (!task) return;
    void moveTask(task, destination.slice("category:".length));
  }

  const saveLabel = saving ? t("Saving") : selectedView === "new" ? t("Create category") : t("Save changes");

  return (
    <>
      <Sheet open={open} onOpenChange={(nextOpen) => dispatch({ type: "openChanged", open: nextOpen })}>
        <SheetTrigger asChild>
          <Button size="sm" variant="outline">
            <TagsIcon data-icon="inline-start" />
            {t("Category management")}
          </Button>
        </SheetTrigger>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>{t("Task category management")}</SheetTitle>
            <SheetDescription>
              {t(
                "Categories are used for task filtering and archiving; edits never affect task execution, and deletion moves tasks to Uncategorized.",
              )}
            </SheetDescription>
          </SheetHeader>
          <DndContext
            sensors={sensors}
            onDragStart={handleDragStart}
            onDragCancel={() => dispatch({ type: "dragChanged", patch: { activeTaskID: null } })}
            onDragEnd={handleDragEnd}
          >
            <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
              <div className="flex min-h-0 flex-col border-b p-3 lg:border-r lg:border-b-0">
                <Button type="button" variant="outline" className="w-full" onClick={startNew}>
                  <PlusIcon data-icon="inline-start" />
                  {t("New category")}
                </Button>
                <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                  <div className="flex flex-col gap-1 pr-2">
                    <CategoryDropTarget
                      value="uncategorized"
                      name={t("Uncategorized")}
                      count={uncategorizedCount}
                      selected={selectedView === "uncategorized"}
                      disabled={movingTaskID != null}
                      onSelect={selectUncategorized}
                    />
                    {categories.map((category) => (
                      <CategoryDropTarget
                        key={category.id}
                        value={String(category.id)}
                        name={category.name}
                        count={category.task_count}
                        selected={selectedView === category.id}
                        disabled={movingTaskID != null}
                        onSelect={() => selectCategory(category)}
                      />
                    ))}
                  </div>
                </ScrollArea>
              </div>
              <ScrollArea className="min-h-0">
                <FieldGroup className="p-6">
                  {selectedView !== "uncategorized" && (
                    <Field>
                      <FieldLabel htmlFor="task-category-name">{t("Category name")}</FieldLabel>
                      <Input
                        id="task-category-name"
                        value={draftName}
                        onChange={(event) => dispatch({ type: "draftNameChanged", draftName: event.target.value })}
                        placeholder={t("e.g. External assessment")}
                        maxLength={80}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") void saveCategory();
                        }}
                      />
                      <FieldDescription>
                        {selectedCategory
                          ? t(
                              "{count} tasks currently use this category. Renaming updates the task list accordingly.",
                              {
                                count: selectedCategory.task_count,
                              },
                            )
                          : t("Once created, it is usable in the create-task form and task list filters.")}
                      </FieldDescription>
                    </Field>
                  )}
                  {selectedView !== "new" && (
                    <Field>
                      <div className="flex flex-wrap items-end justify-between gap-2">
                        <div className="flex min-w-0 flex-col gap-1">
                          <FieldLabel>{selectedCategory ? t("Category tasks") : t("Uncategorized tasks")}</FieldLabel>
                          <FieldDescription>
                            {selectedCategory
                              ? t("This category contains {count} tasks.", { count: visibleTasks.length })
                              : t("{count} tasks are not yet categorized.", { count: visibleTasks.length })}
                          </FieldDescription>
                        </div>
                      </div>
                      {visibleTasks.length === 0 ? (
                        <Empty className="min-h-36 border">
                          <EmptyHeader>
                            <EmptyTitle>
                              {selectedCategory ? t("No tasks in this category") : t("No uncategorized tasks")}
                            </EmptyTitle>
                            <EmptyDescription>{t("Content appears here once tasks are assigned.")}</EmptyDescription>
                          </EmptyHeader>
                        </Empty>
                      ) : (
                        <ItemGroup className="gap-2">
                          {visibleTasks.map((task) => (
                            <DraggableCategoryTask
                              key={task.id}
                              task={task}
                              moving={movingTaskID === task.id}
                              disabled={movingTaskID != null}
                            />
                          ))}
                        </ItemGroup>
                      )}
                    </Field>
                  )}
                </FieldGroup>
              </ScrollArea>
            </div>
            <DragOverlay>{activeTask ? <CategoryTaskDragPreview task={activeTask} /> : null}</DragOverlay>
          </DndContext>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedCategory && (
              <Button
                type="button"
                variant="destructive"
                className="sm:mr-auto"
                disabled={saving || deleting}
                onClick={() => dispatch({ type: "deleteDialogOpenChanged", open: true })}
              >
                <Trash2Icon data-icon="inline-start" />
                {t("Delete category")}
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => dispatch({ type: "openChanged", open: false })}>
              {t("Close")}
            </Button>
            {selectedView !== "uncategorized" && (
              <Button
                type="button"
                disabled={!draftName.trim() || saving || deleting}
                onClick={() => void saveCategory()}
              >
                {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
                {saveLabel}
              </Button>
            )}
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <AlertDialog
        open={deleteOpen}
        onOpenChange={(nextOpen) => dispatch({ type: "deleteDialogOpenChanged", open: nextOpen })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('Delete category "{name}"?', { name: selectedCategory?.name || t("Unnamed category") })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                'After the category is deleted, its {count} tasks move to "Uncategorized" automatically; task data is not deleted.',
                { count: selectedCategory?.task_count ?? 0 },
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void deleteCategory();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {deleting ? t("Deleting") : t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
