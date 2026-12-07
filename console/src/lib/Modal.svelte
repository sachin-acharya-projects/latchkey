<script lang="ts">
  import type { Snippet } from 'svelte';
  let { title, open = $bindable(false), children, wide = false }: { title: string; open?: boolean; children: Snippet; wide?: boolean } = $props();
  let dialog = $state<HTMLDialogElement | undefined>();
  $effect(() => {
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  });
</script>

<dialog bind:this={dialog} class:wide onclose={() => (open = false)}>
  <header>
    <h2>{title}</h2>
    <button class="ghost small" type="button" aria-label="Close" onclick={() => (open = false)}>✕</button>
  </header>
  {#if open}{@render children()}{/if}
</dialog>

<style>
  dialog { max-height: calc(100vh - 32px); overflow: auto; border: 1px solid var(--line); border-radius: 14px; padding: 22px 24px; width: min(480px, calc(100vw - 32px));
    background: var(--surface); color: var(--fg); box-shadow: var(--shadow); }
  dialog.wide { width: min(720px, calc(100vw - 32px)); }
  dialog::backdrop { background: rgb(10 14 20 / 45%); }
  header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 4px; }
  header h2 { margin: 0; }
</style>
