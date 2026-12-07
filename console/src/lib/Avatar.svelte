<script lang="ts">
  // A person's photo, or their initials on a soft colour unique to them.
  let { name, src = null, size = 40 }: { name: string; src?: string | null; size?: number } = $props();
  const palettes = [
    ['#5ac8fa', '#007aff'], ['#ffd60a', '#ff9500'], ['#ff6482', '#ff2d55'], ['#64d2ff', '#5856d6'],
    ['#30d158', '#248a3d'], ['#bf5af2', '#8944ab'], ['#ff9f0a', '#ff453a'], ['#66d4cf', '#30b0c7']
  ];
  const initials = $derived(
    name.trim().split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join('').toUpperCase() || '?'
  );
  const colors = $derived.by(() => {
    let h = 0;
    for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
    return palettes[h % palettes.length];
  });
  let failed = $state(false);
</script>

{#if src && !failed}
  <img class="avatar" {src} alt="" width={size} height={size} style="width:{size}px;height:{size}px" onerror={() => (failed = true)} />
{:else}
  <span class="avatar initials" aria-hidden="true"
    style="width:{size}px;height:{size}px;font-size:{Math.round(size * 0.4)}px;background:linear-gradient(180deg,{colors[0]},{colors[1]})">{initials}</span>
{/if}

<style>
  .avatar { border-radius: 50%; flex: none; object-fit: cover; display: inline-block; }
  .initials { display: inline-flex; align-items: center; justify-content: center; color: #fff; font-weight: 600; letter-spacing: 0.01em; }
</style>
