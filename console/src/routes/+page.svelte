<script lang="ts">
  import { resolve } from '$app/paths';
  import { onMount } from 'svelte';
  import { api, ago, describeEvent, type Matrix, type AuditEvent, type Page } from '#lib/api.ts';
  import { session } from '#lib/session.svelte.ts';

  let matrix = $state<Matrix | null>(null);
  let events = $state<AuditEvent[]>([]);
  let error = $state('');

  onMount(async () => {
    try {
      [matrix, events] = await Promise.all([
        api.get<Matrix>('/access/matrix'),
        api.get<Page<AuditEvent>>('/audit', { limit: '8' }).then((p) => p.data).catch(() => [])
      ]);
    } catch (e) {
      error = (e as Error).message;
    }
  });

  const names = $derived(Object.fromEntries((matrix?.users ?? []).map((u) => [u.id, u.name])));
  const todo = $derived.by(() => {
    if (!matrix) return [];
    const items: { text: string; href: string }[] = [];
    const granted = new Set<string>();
    for (const r of [...matrix.groups, ...matrix.users]) for (const [app, gs] of Object.entries(r.grants)) if (gs.length) granted.add(app);
    for (const a of matrix.apps) if (a.slug !== 'latchkey' && !granted.has(a.slug)) items.push({ text: `${a.name} has no access granted yet — nobody can use it`, href: `/access` });
    const off = matrix.users.filter((u) => u.status && u.status !== 'active');
    if (off.length) items.push({ text: `${off.length} account(s) disabled or locked`, href: '/people' });
    if (matrix.apps.length <= 1) items.push({ text: 'No apps yet — add your first service', href: '/apps' });
    return items;
  });
</script>

<div class="page-head">
  <div>
    <h1>Hello, {session.me?.display_name || session.me?.username}</h1>
    <p>Who can use what across your services.</p>
  </div>
  <div class="row">
    <a class="button" href={resolve("/apps")}>Add a service</a>
    <a class="button ghost" href={resolve("/people")}>Add a person</a>
  </div>
</div>

{#if error}<div class="notice bad">{error}</div>{/if}

{#if matrix}
  <div class="grid">
    <a class="card stat" href={resolve("/people")}><span class="n">{matrix.users.length}</span>people</a>
    <a class="card stat" href={resolve("/groups")}><span class="n">{matrix.groups.length}</span>groups</a>
    <a class="card stat" href={resolve("/apps")}><span class="n">{matrix.apps.length - 1}</span>services</a>
  </div>

  <div class="two">
    <section class="card">
      <h2>Needs attention</h2>
      {#if todo.length === 0}
        <p class="muted">Nothing — everything has access set up.</p>
      {:else}
        <ul class="todo">{#each todo as t}<li><a href={resolve(t.href as "/")}>{t.text}</a></li>{/each}</ul>
      {/if}
    </section>
    <section class="card">
      <div class="row"><h2>Recent activity</h2><span class="spacer"></span><a href={resolve("/activity")}>All</a></div>
      {#if events.length === 0}<p class="muted">No activity yet.</p>{/if}
      <ul class="events">
        {#each events as e}<li><span>{describeEvent(e, names)}</span> <span class="faint">{ago(e.ts)}</span></li>{/each}
      </ul>
    </section>
  </div>
{/if}

<style>
  .stat { display: flex; align-items: baseline; gap: 10px; color: var(--muted); font-weight: 500; }
  .stat:hover { text-decoration: none; border-color: var(--accent); }
  .n { font-size: 2rem; font-weight: 700; color: var(--fg); }
  .two { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 16px; }
  @media (max-width: 900px) { .two { grid-template-columns: 1fr; } }
  ul { margin: 0; padding: 0; list-style: none; }
  .todo li { padding: 8px 0; border-bottom: 1px solid var(--line); }
  .todo li:last-child, .events li:last-child { border: 0; }
  .events li { padding: 6px 0; border-bottom: 1px solid var(--line); display: flex; justify-content: space-between; gap: 8px; }
</style>
