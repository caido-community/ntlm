<script setup lang="ts">
import Button from "primevue/button";
import Column from "primevue/column";
import DataTable from "primevue/datatable";
import ToggleSwitch from "primevue/toggleswitch";

import { useConfigStore } from "@/stores/config";
import type { RuleConfig } from "@/types";

const { onEdit, onAddAsUpstream } = defineProps<{
  onEdit: (rule: RuleConfig, index: number) => void;
  onAddAsUpstream: (rule: RuleConfig) => void;
}>();

const store = useConfigStore();

const handleRowReorder = async (event: {
  value: RuleConfig[];
  dragIndex: number;
  dropIndex: number;
}) => {
  await store.reorderRules(event);
};

const handleToggleRule = async (index: number) => {
  await store.toggleRule(index);
};

const handleRemoveRule = async (index: number) => {
  await store.removeRule(index);
};
</script>

<template>
  <div class="rounded bg-surface-page p-1">
    <DataTable
      :value="store.config.rules"
      row-reorder
      striped-rows
      size="small"
      class="w-full [&_th]:border-t-0! [&_th]:whitespace-nowrap [&_tbody_tr:last-child_td]:border-b-0!"
      @row-reorder="handleRowReorder"
    >
      <Column
        row-reorder
        row-reorder-icon="fas fa-grip-vertical"
        class="w-12"
      />
      <Column class="w-20">
        <template #body="{ data, index }">
          <ToggleSwitch
            :model-value="data.enabled"
            aria-label="Enabled"
            @update:model-value="handleToggleRule(index)"
          />
        </template>
      </Column>
      <Column field="name" header="Name" />
      <Column header="Included Domains">
        <template #body="{ data }">
          <div class="text-caption">
            {{ data.allowList.length > 0 ? data.allowList.join(", ") : "All" }}
          </div>
        </template>
      </Column>
      <Column header="Excluded Domains">
        <template #body="{ data }">
          <div class="text-caption">
            {{ data.denyList.length > 0 ? data.denyList.join(", ") : "None" }}
          </div>
        </template>
      </Column>
      <Column header="Actions">
        <template #body="{ data, index }">
          <div class="flex gap-2">
            <Button
              icon="fas fa-pencil"
              severity="contrast"
              size="small"
              text
              @click="onEdit(data, index)"
            />
            <Button
              v-tooltip.bottom="{
                value: 'Add as upstream plugin',
              }"
              icon="fas fa-square-plus"
              severity="contrast"
              size="small"
              text
              @click="onAddAsUpstream(data)"
            />
            <Button
              icon="fas fa-trash"
              severity="danger"
              size="small"
              text
              @click="handleRemoveRule(index)"
            />
          </div>
        </template>
      </Column>
    </DataTable>
  </div>
</template>
