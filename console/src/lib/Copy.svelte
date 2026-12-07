<script lang="ts">
  import Icon from './Icon.svelte';
  let { value, secret = false }: { value: string; secret?: boolean } = $props();
  let copied = $state(false);
  async function copy() {
    await navigator.clipboard.writeText(value);
    copied = true;
    setTimeout(() => (copied = false), 1500);
  }
</script>

<span class="copy" class:secret>
  <code>{value}</code>
  <button class="icon" type="button" aria-label="Copy" title={copied ? 'Copied' : 'Copy'} onclick={copy}><Icon name={copied ? 'check' : 'copy'} size={15} /></button>
</span>

<style>
  .copy { display: inline-flex; align-items: center; gap: var(--s2); max-width: 100%; padding: 3px 3px 3px var(--s3); border-radius: 10px; background: var(--fill); }
  .copy.secret { background: var(--orange-tint); }
  code { overflow-wrap: anywhere; font-size: 13px; }
  .copy button { width: 28px; min-height: 28px; background: var(--surface); }
</style>
