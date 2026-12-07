<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Status from '#lib/Status.svelte';
  import Avatar from '#lib/Avatar.svelte';
  import Icon from '#lib/Icon.svelte';
  import { api, ApiError, type Group, type User, type Matrix, type Page } from '#lib/api.ts';

  type Member = { user_id: string; username: string; display_name: string; status: string; avatar_url?: string; expires_at: string | null };
  let groups = $state<Group[]>([]);
  let counts = $state<Record<string, number>>({});
  let error = $state('');
  async function load() {
    try {
      const [g, m] = await Promise.all([api.get<Page<Group>>('/groups'), api.get<Matrix>('/access/matrix')]);
      groups = g.data;
      counts = Object.fromEntries(m.groups.map((r) => [r.id, r.members ?? 0]));
    } catch (e) {
      error = (e as Error).message;
    }
  }
  onMount(load);

  let addOpen = $state(false);
  let form = $state({ name: '', slug: '', description: '', parent: '' });
  let addErr = $state<ApiError | null>(null);
  let slugTouched = $state(false);
  const slugify = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 63);
  async function add() {
    addErr = null;
    try {
      await api.post('/groups', { ...form, slug: form.slug || slugify(form.name) });
      addOpen = false;
      form = { name: '', slug: '', description: '', parent: '' };
      slugTouched = false;
      await load();
    } catch (e) {
      addErr = e as ApiError;
    }
  }

  let sel = $state<Group | null>(null);
  let members = $state<Member[]>([]);
  let users = $state<User[]>([]);
  let pick = $state('');
  let days = $state(0);
  let open = $state(false);
  let msg = $state('');
  async function show(g: Group) {
    sel = g;
    msg = '';
    open = true;
    [members, users] = await Promise.all([
      api.get<Page<Member>>(`/groups/${g.slug}/members`).then((p) => p.data),
      api.get<Page<User>>('/users', { limit: '500' }).then((p) => p.data)
    ]);
  }
  const candidates = $derived(users.filter((u) => !members.some((m) => m.user_id === u.id)));
  async function addMember() {
    if (!sel || !pick) return;
    await api.put(`/groups/${sel.slug}/members/${pick}`, days > 0 ? { expires_at: new Date(Date.now() + days * 86400000).toISOString() } : undefined);
    pick = '';
    days = 0;
    await show(sel);
    await load();
  }
  async function removeMember(m: Member) {
    if (!sel) return;
    await api.del(`/groups/${sel.slug}/members/${m.user_id}`);
    await show(sel);
    await load();
  }
  async function del() {
    if (!sel || !confirm(`Delete the group ${sel.name}? Access given to the group is removed too.`)) return;
    try {
      await api.del('/groups/' + sel.slug);
      open = false;
      await load();
    } catch (e) {
      msg = (e as Error).message;
    }
  }
</script>

<header class="page-head">
  <div><h1>Groups</h1><p>Give access to a group once, then add people to it.</p></div>
  <button type="button" onclick={() => (addOpen = true)}><Icon name="plus" size={17} stroke={2.2} /> New group</button>
</header>
{#if error}<div class="notice red">{error}</div>{/if}

<div class="group">
  {#each groups as g (g.id)}
    <button type="button" class="item has-avatar" onclick={() => show(g)}>
      <span class="gtile"><Icon name="people" size={20} stroke={2} /></span>
      <span class="text"><span class="title">{g.name}</span><span class="sub">{g.description || 'group:' + g.slug}{g.parent ? ' · inside ' + g.parent : ''}</span></span>
      <span class="meta">{counts[g.slug] ?? 0} member{counts[g.slug] === 1 ? '' : 's'}</span>
      <span class="chev"><Icon name="chevron" size={16} /></span>
    </button>
  {:else}
    <div class="empty"><Icon name="people" size={36} stroke={1.4} /><strong>No groups yet</strong>Start with something like “Family” or “Guests”.</div>
  {/each}
</div>

<Modal title="New group" bind:open={addOpen}>
  <form id="add-group" onsubmit={(e) => { e.preventDefault(); add(); }}>
    <label class="field"><span>Name</span><input id="gn" required placeholder="Family" bind:value={form.name} oninput={() => { if (!slugTouched) form.slug = slugify(form.name); }} /></label>
    <label class="field"><span>ID <span class="hint">used in rules and the CLI · can't be changed later</span></span><input id="gs" bind:value={form.slug} oninput={() => (slugTouched = true)} />
      {#if addErr?.field('slug')}<span class="error">{addErr.field('slug')}</span>{/if}</label>
    <label class="field"><span>Description <span class="hint">optional</span></span><input id="gd" bind:value={form.description} /></label>
    {#if groups.length}
      <label class="field"><span>Inside another group <span class="hint">members also get that group's access</span></span>
        <select id="gp" bind:value={form.parent}><option value="">No</option>{#each groups.filter((x) => !x.parent) as p}<option value={p.slug}>{p.name}</option>{/each}</select>
        {#if addErr?.field('parent')}<span class="error">{addErr.field('parent')}</span>{/if}</label>
    {/if}
  </form>
  {#snippet footer()}
    <button class="secondary" type="button" onclick={() => (addOpen = false)}>Cancel</button>
    <button type="submit" form="add-group">Create</button>
  {/snippet}
</Modal>

<Modal title={sel?.name ?? ''} bind:open wide>
  {#if sel}
    {#if msg}<div class="notice red">{msg}</div>{/if}
    <h3>Members</h3>
    <div class="group">
      {#each members as m (m.user_id)}
        <div class="item has-avatar">
          <Avatar name={m.display_name || m.username} src={m.avatar_url} size={36} />
          <span class="text"><span class="title">{m.display_name || m.username}</span><span class="sub">@{m.username}{m.expires_at ? ' · until ' + new Date(m.expires_at).toLocaleDateString() : ''}</span></span>
          {#if m.status !== 'active'}<Status status={m.status} />{/if}
          <button class="plain small" type="button" onclick={() => removeMember(m)}>Remove</button>
        </div>
      {:else}
        <div class="item"><span class="secondary">Nobody in this group yet.</span></div>
      {/each}
    </div>
    {#if candidates.length}
      <div class="row addm">
        <select bind:value={pick} aria-label="Person to add" style="flex:1;min-width:200px"><option value="">Add a person…</option>
          {#each candidates as u}<option value={u.id}>{u.display_name || u.username} (@{u.username})</option>{/each}</select>
        <label class="row days"><input type="number" min="0" bind:value={days} aria-label="Days (0 = permanent)" /><span class="secondary small">days</span></label>
        <button type="button" disabled={!pick} onclick={addMember}>Add</button>
      </div>
      <p class="tertiary small">Days: leave 0 for permanent membership, or set e.g. 7 for a guest.</p>
    {/if}
    <div class="row foot"><span class="tertiary small">ID <code>group:{sel.slug}</code></span><span class="spacer"></span>
      <button class="destructive" type="button" onclick={del}><Icon name="trash" size={16} /> Delete group</button></div>
  {/if}
</Modal>

<style>
  .gtile { width: 40px; height: 40px; border-radius: 12px; background: linear-gradient(180deg, #c77dff, var(--purple)); color: #fff;
    display: inline-flex; align-items: center; justify-content: center; flex: none; }
  .addm { margin-top: var(--s4); }
  .days input { width: 72px; }
  .days { gap: var(--s2); flex-wrap: nowrap; }
  .foot { margin-top: var(--s8); }
  p.small { margin-top: var(--s2); padding-left: 2px; }
</style>
