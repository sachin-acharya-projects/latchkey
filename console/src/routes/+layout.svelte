<script lang="ts">
  import '../app.css';
  import { page } from '$app/state';
  import { resolve } from '$app/paths';
  import { onMount, type Snippet } from 'svelte';
  import { session, loadSession } from '#lib/session.svelte.ts';
  import { getCsrf } from '#lib/api.ts';
  import Icon, { type IconName } from '#lib/Icon.svelte';
  import Avatar from '#lib/Avatar.svelte';

  let { children }: { children: Snippet } = $props();
  onMount(loadSession);

  // macOS System Settings-style colour tiles.
  const nav: { href: '/' | '/access' | '/people' | '/groups' | '/apps' | '/activity'; label: string; icon: IconName; color: string }[] = [
    { href: '/', label: 'Overview', icon: 'home', color: 'var(--accent)' },
    { href: '/access', label: 'Access', icon: 'shield', color: 'var(--green)' },
    { href: '/people', label: 'People', icon: 'person', color: 'var(--orange)' },
    { href: '/groups', label: 'Groups', icon: 'people', color: 'var(--purple)' },
    { href: '/apps', label: 'Services', icon: 'apps', color: 'var(--indigo)' },
    { href: '/activity', label: 'Activity', icon: 'activity', color: 'var(--gray)' }
  ];
  const root = resolve('/').replace(/\/$/, '');
  function active(href: string) {
    const p = page.url.pathname.slice(root.length) || '/';
    return href === '/' ? p === '/' : p.startsWith(href);
  }
  let menuOpen = $state(false);
  const me = $derived(session.me);
  const method = $derived(me?.acr === 'gold' ? 'Passkey' : me?.acr === 'silver' ? 'Two-step' : 'Password');
</script>

<div class="shell">
  <aside class:open={menuOpen}>
    <div class="brand"><span class="logo"><Icon name="key" size={16} stroke={2.2} /></span>Latchkey</div>
    <nav>
      {#each nav as n}
        <a href={resolve(n.href)} class:active={active(n.href)} onclick={() => (menuOpen = false)}>
          <span class="tile" style="background:{n.color}"><Icon name={n.icon} size={15} stroke={2.1} /></span>{n.label}
        </a>
      {/each}
    </nav>
    {#if me}
      <div class="me">
        <Avatar name={me.display_name || me.username || '?'} src={me.avatar_url} size={34} />
        <div class="who">
          <strong>{me.display_name || me.username}</strong>
          <span>{method}</span>
        </div>
        <a class="icon-link" href="/account" title="Your account" aria-label="Your account"><Icon name="person" size={17} /></a>
        <form method="post" action="/logout">
          <input type="hidden" name="csrf" value={getCsrf()} />
          <button class="icon" type="submit" title="Sign out" aria-label="Sign out"><Icon name="logout" size={16} /></button>
        </form>
      </div>
    {/if}
  </aside>
  {#if menuOpen}<button class="scrim" type="button" aria-label="Close menu" onclick={() => (menuOpen = false)}></button>{/if}

  <main>
    <button class="icon menu" type="button" aria-label="Menu" onclick={() => (menuOpen = true)}><Icon name="menu" size={18} /></button>
    {#if session.error && !me}
      <div class="notice red">{session.error}</div>
    {:else if me}
      {@render children()}
    {:else}
      <p class="secondary">Loading…</p>
    {/if}
  </main>
</div>

<style>
  /* minmax(0, 1fr): a grid column never grows wider than the screen to fit content. */
  .shell { display: grid; grid-template-columns: 252px minmax(0, 1fr); min-height: 100vh; }
  aside { position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column; gap: var(--s5); padding: var(--s5) var(--s3);
    background: var(--sidebar); backdrop-filter: saturate(180%) blur(24px); -webkit-backdrop-filter: saturate(180%) blur(24px);
    border-right: 0.5px solid var(--separator); }
  .brand { display: flex; align-items: center; gap: var(--s3); font-size: 17px; font-weight: 650; letter-spacing: -0.02em; padding: var(--s1) var(--s3) 0; }
  .logo { width: 30px; height: 30px; border-radius: 8px; display: inline-flex; align-items: center; justify-content: center; color: #fff;
    background: linear-gradient(180deg, #3b8cff, #0058d6); box-shadow: 0 2px 6px rgba(0, 88, 214, 0.35); }
  nav { display: flex; flex-direction: column; gap: 2px; }
  nav a { display: flex; align-items: center; gap: var(--s3); height: 36px; padding: 0 var(--s2); border-radius: 9px; color: var(--label); font-size: 14px; font-weight: 500; }
  nav a:hover { background: var(--fill); text-decoration: none; }
  nav a.active { background: var(--accent); color: #fff; }
  .tile { width: 24px; height: 24px; border-radius: 7px; display: inline-flex; align-items: center; justify-content: center; color: #fff; flex: none; }
  nav a.active .tile { box-shadow: 0 0 0 1.5px rgba(255, 255, 255, 0.55); }
  .me { margin-top: auto; display: flex; align-items: center; gap: var(--s3); padding: var(--s3) var(--s2) 0; border-top: 0.5px solid var(--separator); }
  .who { flex: 1; min-width: 0; display: flex; flex-direction: column; line-height: 1.25; }
  .who strong { font-size: 13px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .who span { font-size: 12px; color: var(--secondary); }
  .me form { margin: 0; }
  .icon-link { width: 32px; height: 32px; border-radius: 99px; display: inline-flex; align-items: center; justify-content: center; color: var(--secondary); background: var(--fill); }
  .icon-link:hover { color: var(--label); background: var(--fill-strong); }
  main { padding: var(--s10) var(--s12) var(--s12); max-width: 1160px; width: 100%; }
  .menu, .scrim { display: none; }
  @media (max-width: 820px) {
    .shell { grid-template-columns: minmax(0, 1fr); }
    aside { position: fixed; z-index: 20; inset: 0 auto 0 0; width: 280px; transform: translateX(-105%); transition: transform 0.25s cubic-bezier(0.2, 0.9, 0.3, 1);
      box-shadow: none; }
    aside.open { transform: none; box-shadow: var(--shadow-sheet); }
    .scrim { display: block; position: fixed; inset: 0; z-index: 10; background: rgba(0, 0, 0, 0.25); border-radius: 0; min-height: 0; }
    main { padding: var(--s5) var(--s4) var(--s10); }
    .menu { display: inline-flex; margin-bottom: var(--s5); }
  }
</style>
