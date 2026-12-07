<script lang="ts">
  import '../app.css';
  import { page } from '$app/state';
  import { resolve } from '$app/paths';
  import { onMount, type Snippet } from 'svelte';
  import { session, loadSession } from '#lib/session.svelte.ts';
  import { getCsrf } from '#lib/api.ts';

  let { children }: { children: Snippet } = $props();
  onMount(loadSession);

  const nav = [
    { href: '/', label: 'Home', icon: '⌂' },
    { href: '/access', label: 'Access', icon: '▦' },
    { href: '/people', label: 'People', icon: '◉' },
    { href: '/groups', label: 'Groups', icon: '◎' },
    { href: '/apps', label: 'Apps', icon: '▣' },
    { href: '/activity', label: 'Activity', icon: '≡' }
  ];
  function active(href: string) {
    const root = resolve('/').replace(/\/$/, '');
    const p = page.url.pathname.slice(root.length) || '/';
    return href === '/' ? p === '/' : p.startsWith(href);
  }
  let menuOpen = $state(false);
</script>

<div class="shell">
  <aside class:open={menuOpen}>
    <div class="brand">🔐 Latchkey</div>
    <nav>
      {#each nav as n}
        <a href={resolve(n.href as "/")} class:active={active(n.href)} onclick={() => (menuOpen = false)}><span>{n.icon}</span>{n.label}</a>
      {/each}
    </nav>
    {#if session.me}
      <div class="me">
        <div><strong>{session.me.display_name || session.me.username}</strong><br /><span class="faint">{session.me.acr === 'gold' ? 'signed in with passkey' : session.me.acr === 'silver' ? 'signed in with 2-step' : 'signed in'}</span></div>
        <a href="/account">Account</a>
        <form method="post" action="/logout"><input type="hidden" name="csrf" value={getCsrf()} /><button class="link" type="submit">Sign out</button></form>
      </div>
    {/if}
  </aside>
  <main>
    <button class="ghost small menu" type="button" onclick={() => (menuOpen = !menuOpen)}>☰ Menu</button>
    {#if session.error && !session.me}
      <div class="notice bad">{session.error}</div>
    {:else if session.me}
      {@render children()}
    {:else}
      <p class="muted">Loading…</p>
    {/if}
  </main>
</div>

<style>
  .shell { display: grid; grid-template-columns: 220px 1fr; min-height: 100vh; }
  aside { background: var(--surface); border-right: 1px solid var(--line); padding: 20px 14px; display: flex; flex-direction: column; gap: 18px;
    position: sticky; top: 0; height: 100vh; }
  .brand { font-weight: 700; font-size: 1.1rem; padding: 0 8px; }
  nav { display: flex; flex-direction: column; gap: 2px; }
  nav a { display: flex; gap: 10px; align-items: center; padding: 8px 10px; border-radius: 8px; color: var(--muted); font-weight: 500; }
  nav a span { width: 18px; text-align: center; }
  nav a:hover { background: var(--surface-2); text-decoration: none; color: var(--fg); }
  nav a.active { background: var(--accent-soft); color: var(--accent); }
  .me { margin-top: auto; font-size: 0.88rem; display: flex; flex-direction: column; gap: 6px; padding: 12px 8px 0; border-top: 1px solid var(--line); }
  .me form { margin: 0; }
  main { padding: 28px 32px 48px; max-width: 1180px; width: 100%; }
  .menu { display: none; margin-bottom: 12px; }
  @media (max-width: 760px) {
    .shell { grid-template-columns: 1fr; }
    aside { position: fixed; inset: 0 30% 0 0; z-index: 10; transform: translateX(-100%); transition: transform 0.15s; box-shadow: var(--shadow); }
    aside.open { transform: none; }
    main { padding: 16px; }
    .menu { display: inline-flex; }
  }
</style>
