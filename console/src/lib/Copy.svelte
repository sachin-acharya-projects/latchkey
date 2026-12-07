<script lang="ts">
  let { value, secret = false }: { value: string; secret?: boolean } = $props();
  let copied = $state(false);
  async function copy() {
    await navigator.clipboard.writeText(value);
    copied = true;
    setTimeout(() => (copied = false), 1500);
  }
</script>

<span class="copy"><code class:secret>{value}</code><button class="ghost small" type="button" onclick={copy}>{copied ? 'Copied' : 'Copy'}</button></span>

<style>
  .copy { display: inline-flex; align-items: center; gap: 8px; max-width: 100%; }
  code { background: var(--surface-2); padding: 3px 8px; border-radius: 6px; overflow-wrap: anywhere; }
  code.secret { border: 1px dashed var(--warn); }
</style>
