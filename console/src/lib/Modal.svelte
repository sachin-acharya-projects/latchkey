<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  let { title, open = $bindable(false), children, wide = false, footer }:
    { title: string; open?: boolean; children: Snippet; wide?: boolean; footer?: Snippet } = $props();
  let dialog: HTMLDialogElement | undefined = $state();
  $effect(() => {
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  });
</script>

<!-- A sheet: title bar, scrolling body, optional fixed footer. -->
<dialog bind:this={dialog} class:wide onclose={() => (open = false)}>
  <header>
    <h2>{title}</h2>
    <button class="icon" type="button" aria-label="Close" onclick={() => (open = false)}><Icon name="close" size={16} stroke={2.2} /></button>
  </header>
  {#if open}
    <div class="body">{@render children()}</div>
    {#if footer}<footer>{@render footer()}</footer>{/if}
  {/if}
</dialog>

<style>
  dialog { border: 0; border-radius: var(--r-xl); padding: 0; width: min(520px, calc(100vw - 32px)); max-height: calc(100vh - 48px);
    background: var(--sheet); color: var(--label); box-shadow: var(--shadow-sheet); overflow: hidden; }
  dialog[open] { display: flex; flex-direction: column; animation: rise 0.22s cubic-bezier(0.2, 0.9, 0.3, 1.1); }
  dialog.wide { width: min(760px, calc(100vw - 32px)); }
  dialog::backdrop { background: rgba(0, 0, 0, 0.28); backdrop-filter: blur(4px); }
  header { display: flex; align-items: center; justify-content: space-between; gap: var(--s4); padding: var(--s5) var(--s6) var(--s3); }
  .body { padding: var(--s2) var(--s6) var(--s6); overflow: auto; }
  footer { display: flex; gap: var(--s3); justify-content: flex-end; padding: var(--s4) var(--s6); border-top: 0.5px solid var(--separator); }
  @keyframes rise { from { opacity: 0; transform: translateY(12px) scale(0.98); } }
</style>
