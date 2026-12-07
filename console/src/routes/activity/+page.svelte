<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '#lib/Icon.svelte';
  import Avatar from '#lib/Avatar.svelte';
  import { api, ago, describeEvent, type AuditEvent, type Page, type User } from '#lib/api.ts';

  let events = $state<AuditEvent[]>([]);
  let cursor = $state('');
  let action = $state('');
  let error = $state('');
  let people = $state<Record<string, User>>({});
  async function load(more = false) {
    try {
      const p = await api.get<Page<AuditEvent>>('/audit', { limit: '50', action, cursor: more ? cursor : '' });
      events = more ? [...events, ...p.data] : p.data;
      cursor = p.data.length === 50 ? (p.next_cursor ?? '') : '';
    } catch (e) {
      error = (e as Error).message;
    }
  }
  onMount(async () => {
    load();
    const us = await api.get<Page<User>>('/users', { limit: '500' }).catch(() => ({ data: [] as User[] }));
    people = Object.fromEntries(us.data.map((u) => [u.id, u]));
  });
  const names = $derived(Object.fromEntries(Object.values(people).map((u) => [u.id, u.display_name || u.username])));
  const actorOf = (e: AuditEvent) => (e.actor.startsWith('user:') ? people[e.actor.slice(5)] : undefined);
</script>

<header class="page-head">
  <div><h1>Activity</h1><p>Every change and sign-in, in a tamper-evident log.</p></div>
  <label class="search"><Icon name="search" size={17} /><input placeholder="Filter, e.g. user.disabled" bind:value={action} onchange={() => load()} aria-label="Filter by action" /></label>
</header>
{#if error}<div class="notice red">{error}</div>{/if}

<div class="group">
  {#each events as e (e.seq)}
    {@const who = actorOf(e)}
    <div class="item has-avatar" title={e.ts}>
      {#if who}<Avatar name={who.display_name || who.username} src={who.avatar_url} size={32} />
      {:else}<span class="sys"><Icon name={e.actor === 'cli' ? 'apps' : 'shield'} size={16} stroke={2} /></span>{/if}
      <span class="text"><span class="title">{describeEvent(e, names)}</span><span class="sub"><code>{e.action}</code>{e.ip ? ' · ' + e.ip : ''}</span></span>
      <span class="meta">{ago(e.ts)}</span>
    </div>
  {:else}
    <div class="empty"><Icon name="activity" size={36} stroke={1.4} /><strong>No events</strong></div>
  {/each}
</div>
{#if cursor}<div class="more"><button class="secondary" type="button" onclick={() => load(true)}>Load more</button></div>{/if}

<style>
  .search { display: flex; align-items: center; gap: var(--s2); width: 300px; padding: 0 var(--s3); background: var(--fill); border-radius: 10px; color: var(--secondary); }
  .search input { background: none !important; border: 0 !important; box-shadow: none !important; padding-left: 0; }
  .sys { width: 32px; height: 32px; border-radius: 50%; background: var(--fill); color: var(--secondary); display: inline-flex; align-items: center; justify-content: center; flex: none; }
  .more { display: flex; justify-content: center; margin-top: var(--s5); }
</style>
