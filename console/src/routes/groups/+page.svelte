<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Status from '#lib/Status.svelte';
  import { api, ApiError, type Group, type User, type Page } from '#lib/api.ts';

  type Member = { user_id: string; username: string; display_name: string; status: string; expires_at: string | null };
  let groups = $state<Group[]>([]);
  let error = $state('');
  async function load() {
    try {
      groups = (await api.get<Page<Group>>('/groups')).data;
    } catch (e) {
      error = (e as Error).message;
    }
  }
  onMount(load);

  let addOpen = $state(false);
  let form = $state({ name: '', slug: '', description: '', parent: '' });
  let addErr = $state<ApiError | null>(null);
  const slugify = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 63);
  let slugTouched = $state(false);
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
  }
  async function removeMember(m: Member) {
    if (!sel) return;
    await api.del(`/groups/${sel.slug}/members/${m.user_id}`);
    await show(sel);
  }
  async function del() {
    if (!sel || !confirm(`Delete group ${sel.name}? Access given to the group is removed too.`)) return;
    try {
      await api.del('/groups/' + sel.slug);
      open = false;
      await load();
    } catch (e) {
      msg = (e as Error).message;
    }
  }
</script>

<div class="page-head">
  <div><h1>Groups</h1><p>Give access to groups, then add people to them.</p></div>
  <button type="button" onclick={() => (addOpen = true)}>New group</button>
</div>
{#if error}<div class="notice bad">{error}</div>{/if}

{#if groups.length === 0}
  <div class="card empty"><strong>No groups yet</strong>Start with something like “Family” or “Guests”.</div>
{:else}
  <div class="grid">
    {#each groups as g (g.id)}
      <button type="button" class="card tile" onclick={() => show(g)}>
        <strong>{g.name}</strong>
        <span class="muted">{g.description || g.slug}</span>
        {#if g.parent}<span class="badge">inside {g.parent}</span>{/if}
      </button>
    {/each}
  </div>
{/if}

<Modal title="New group" bind:open={addOpen}>
  <form onsubmit={(e) => { e.preventDefault(); add(); }}>
    <label for="gn">Name</label>
    <input id="gn" required bind:value={form.name} oninput={() => { if (!slugTouched) form.slug = slugify(form.name); }} />
    <label for="gs">ID <span class="hint">(used in rules and the CLI; can't be changed later)</span></label>
    <input id="gs" bind:value={form.slug} oninput={() => (slugTouched = true)} />
    {#if addErr?.field('slug')}<div class="field-error">{addErr.field('slug')}</div>{/if}
    <label for="gd">Description <span class="hint">(optional)</span></label>
    <input id="gd" bind:value={form.description} />
    {#if groups.length}
      <label for="gp">Inside another group <span class="hint">(optional; members also get that group's access)</span></label>
      <select id="gp" bind:value={form.parent}><option value="">No</option>{#each groups.filter((x) => !x.parent) as p}<option value={p.slug}>{p.name}</option>{/each}</select>
      {#if addErr?.field('parent')}<div class="field-error">{addErr.field('parent')}</div>{/if}
    {/if}
    <div class="row actions"><span class="spacer"></span><button class="ghost" type="button" onclick={() => (addOpen = false)}>Cancel</button><button>Create</button></div>
  </form>
</Modal>

<Modal title={sel?.name ?? ''} bind:open wide>
  {#if sel}
    {#if msg}<p class="notice bad">{msg}</p>{/if}
    <h2>Members</h2>
    {#if members.length === 0}<p class="muted">Nobody in this group yet.</p>{/if}
    <table><tbody>
      {#each members as m}
        <tr><td><strong>{m.display_name}</strong> <span class="faint">@{m.username}</span></td><td><Status status={m.status} /></td>
          <td class="muted">{m.expires_at ? 'until ' + new Date(m.expires_at).toLocaleDateString() : ''}</td>
          <td style="text-align:right"><button class="ghost small" type="button" onclick={() => removeMember(m)}>Remove</button></td></tr>
      {/each}
    </tbody></table>
    {#if candidates.length}
      <div class="row addm">
        <select bind:value={pick} style="flex:1;min-width:180px"><option value="">Add a person…</option>{#each candidates as u}<option value={u.id}>{u.display_name} (@{u.username})</option>{/each}</select>
        <input type="number" min="0" bind:value={days} style="width:90px" title="days (0 = permanent)" /><span class="muted">days</span>
        <button type="button" disabled={!pick} onclick={addMember}>Add</button>
      </div>
    {/if}
    <div class="row actions"><span class="faint">ID: <code>group:{sel.slug}</code></span><span class="spacer"></span><button class="danger" type="button" onclick={del}>Delete group</button></div>
  {/if}
</Modal>

<style>
  .tile { display: flex; flex-direction: column; align-items: flex-start; gap: 4px; text-align: left; color: var(--fg); font-weight: 400; background: var(--surface); border: 1px solid var(--line); }
  .tile:hover { border-color: var(--accent); }
  .addm { margin-top: 14px; }
  .actions { margin-top: 20px; }
</style>
