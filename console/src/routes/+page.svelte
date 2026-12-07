<script lang="ts">
  import { resolve } from '$app/paths';
  import { onMount } from 'svelte';
  import { api, ago, describeEvent, type Matrix, type AuditEvent, type Page } from '#lib/api.ts';
  import { session } from '#lib/session.svelte.ts';
  import Icon, { type IconName } from '#lib/Icon.svelte';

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

  const names = $derived(Object.fromEntries((matrix?.users ?? []).map((u) => [u.id, u.display_name || u.name])));
  const services = $derived((matrix?.apps.length ?? 1) - 1);
  const todo = $derived.by(() => {
    if (!matrix) return [];
    const items: { text: string; href: '/access' | '/people' | '/apps' }[] = [];
    const granted = new Set<string>();
    for (const r of [...matrix.groups, ...matrix.users]) for (const [app, gs] of Object.entries(r.grants)) if (gs.length) granted.add(app);
    for (const a of matrix.apps) if (a.slug !== 'latchkey' && !granted.has(a.slug)) items.push({ text: `Nobody can use ${a.name} yet`, href: '/access' });
    const off = matrix.users.filter((u) => u.status && u.status !== 'active').length;
    if (off) items.push({ text: `${off} account${off === 1 ? ' is' : 's are'} disabled or locked`, href: '/people' });
    if (services === 0) items.push({ text: 'Add your first service', href: '/apps' });
    return items;
  });
  const firstName = $derived((session.me?.display_name || session.me?.username || '').split(' ')[0]);
  const stats: { label: string; icon: IconName; color: string; href: '/people' | '/groups' | '/apps'; n: () => number }[] = [
    { label: 'People', icon: 'person', color: 'var(--orange)', href: '/people', n: () => matrix?.users.length ?? 0 },
    { label: 'Groups', icon: 'people', color: 'var(--purple)', href: '/groups', n: () => matrix?.groups.length ?? 0 },
    { label: 'Services', icon: 'apps', color: 'var(--indigo)', href: '/apps', n: () => services }
  ];
</script>

<header class="page-head">
  <div>
    <h1>Good to see you, {firstName}</h1>
    <p>Who can use what across your services.</p>
  </div>
  <div class="row">
    <a class="btn secondary" href={resolve('/people')}><Icon name="userplus" size={17} /> Add person</a>
    <a class="btn" href={resolve('/apps')}><Icon name="plus" size={17} stroke={2.2} /> Add service</a>
  </div>
</header>

{#if error}<div class="notice red">{error}</div>{/if}

{#if matrix}
  <div class="stats">
    {#each stats as s}
      <a class="stat" href={resolve(s.href)}>
        <span class="tile" style="background:{s.color}"><Icon name={s.icon} size={18} stroke={2} /></span>
        <span class="n">{s.n()}</span>
        <span class="secondary">{s.label}</span>
      </a>
    {/each}
  </div>

  <div class="cols">
    <section>
      <h3>Needs attention</h3>
      <div class="group">
        {#each todo as t}
          <a class="item has-icon" href={resolve(t.href)}>
            <span class="dot"><Icon name="info" size={18} /></span>
            <span class="text"><span class="title">{t.text}</span></span>
            <span class="chev"><Icon name="chevron" size={16} /></span>
          </a>
        {:else}
          <div class="item has-icon"><span class="dot ok"><Icon name="check" size={18} stroke={2.2} /></span><span class="text"><span class="title">All set</span><span class="sub">Every service has access configured.</span></span></div>
        {/each}
      </div>
    </section>
    <section>
      <h3>Recent activity</h3>
      <div class="group">
        {#each events as e (e.seq)}
          <div class="item"><span class="text"><span class="title">{describeEvent(e, names)}</span></span><span class="meta">{ago(e.ts)}</span></div>
        {:else}
          <div class="item"><span class="secondary">No activity yet.</span></div>
        {/each}
        <a class="item" href={resolve('/activity')}><span class="text"><span class="title link">Show all activity</span></span><span class="chev"><Icon name="chevron" size={16} /></span></a>
      </div>
    </section>
  </div>
{/if}

<style>
  .stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--s4); margin-bottom: var(--s8); }
  .stat { display: grid; grid-template-columns: auto 1fr; grid-template-rows: auto auto; column-gap: var(--s4); align-items: center;
    background: var(--surface); border-radius: var(--r-lg); padding: var(--s5); box-shadow: var(--shadow-sm); color: var(--label); }
  .stat:hover { text-decoration: none; box-shadow: var(--shadow); }
  .stat .tile { grid-row: span 2; width: 44px; height: 44px; border-radius: 12px; display: inline-flex; align-items: center; justify-content: center; color: #fff; }
  .n { font-size: 26px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.1; }
  .cols { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: var(--s8); }
  .dot { color: var(--orange); display: inline-flex; width: 28px; justify-content: center; }
  .dot.ok { color: var(--green); }
  .link { color: var(--accent); font-weight: 400; }
  @media (max-width: 900px) { .cols { grid-template-columns: minmax(0, 1fr); } }
  @media (max-width: 560px) {
    .stats { gap: var(--s3); }
    .stat { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto; row-gap: var(--s2); padding: var(--s4); }
    .stat .tile { grid-row: auto; width: 34px; height: 34px; border-radius: 10px; }
    .n { font-size: 22px; }
  }
</style>
