<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ago, describeEvent, type AuditEvent, type Page, type User } from '#lib/api.ts';

  let events = $state<AuditEvent[]>([]);
  let cursor = $state('');
  let action = $state('');
  let error = $state('');
  async function load(more = false) {
    try {
      const p = await api.get<Page<AuditEvent>>('/audit', { limit: '50', action, cursor: more ? cursor : '' });
      events = more ? [...events, ...p.data] : p.data;
      cursor = p.data.length === 50 ? (p.next_cursor ?? '') : '';
    } catch (e) {
      error = (e as Error).message;
    }
  }
  let names = $state<Record<string, string>>({});
  onMount(async () => {
    load();
    const us = await api.get<Page<User>>('/users', { limit: '500' }).catch(() => ({ data: [] as User[] }));
    names = Object.fromEntries(us.data.map((u) => [u.id, u.username]));
  });
  const summary = (e: AuditEvent) =>
    Object.entries(e.data ?? {}).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v}`).join(' · ');
</script>

<div class="page-head">
  <div><h1>Activity</h1><p>Every change and sign-in, in a tamper-evident log.</p></div>
  <input placeholder="Filter by action, e.g. user.disabled" bind:value={action} onchange={() => load()} style="max-width:300px" />
</div>
{#if error}<div class="notice bad">{error}</div>{/if}
<div class="card list">
  <table>
    <thead><tr><th>When</th><th>What happened</th><th>Code</th><th>Details</th></tr></thead>
    <tbody>
      {#each events as e (e.seq)}
        <tr><td class="muted" title={e.ts}>{ago(e.ts)}</td><td>{describeEvent(e, names)}</td><td><code>{e.action}</code></td><td class="muted small">{summary(e)}</td></tr>
      {/each}
    </tbody>
  </table>
  {#if events.length === 0}<div class="empty">No events.</div>{/if}
</div>
{#if cursor}<button class="ghost more" type="button" onclick={() => load(true)}>Load more</button>{/if}

<style>
  .list { padding: 0; overflow-x: auto; }
  .small { font-size: 0.85rem; max-width: 420px; overflow-wrap: anywhere; }
  .more { margin-top: 12px; }
</style>
