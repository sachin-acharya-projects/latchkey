<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Status from '#lib/Status.svelte';
  import { api, ApiError, ago, type User, type Group, type Credential, type Page } from '#lib/api.ts';
  import { session } from '#lib/session.svelte.ts';

  let users = $state<User[]>([]);
  let groups = $state<Group[]>([]);
  let q = $state('');
  let error = $state('');

  async function load() {
    try {
      users = (await api.get<Page<User>>('/users', { q, limit: '500' })).data;
    } catch (e) {
      error = (e as Error).message;
    }
  }
  onMount(async () => {
    await load();
    groups = (await api.get<Page<Group>>('/groups')).data;
  });
  let t: ReturnType<typeof setTimeout>;
  function search() {
    clearTimeout(t);
    t = setTimeout(load, 200);
  }

  // ---- add ----
  let addOpen = $state(false);
  let form = $state({ username: '', email: '', display_name: '', password: '', groups: [] as string[] });
  let addErr = $state<ApiError | null>(null);
  let busy = $state(false);
  async function add() {
    busy = true;
    addErr = null;
    try {
      const u = await api.post<User>('/users', { username: form.username, email: form.email, display_name: form.display_name });
      for (const gr of form.groups) await api.put(`/groups/${gr}/members/${u.id}`);
      if (form.password) await api.put(`/users/${u.id}/password`, { password: form.password });
      addOpen = false;
      form = { username: '', email: '', display_name: '', password: '', groups: [] };
      await load();
    } catch (e) {
      addErr = e as ApiError;
    } finally {
      busy = false;
    }
  }

  // ---- detail ----
  let sel = $state<User | null>(null);
  let selGroups = $state<string[]>([]);
  let creds = $state<Credential[]>([]);
  let detailOpen = $state(false);
  let detailMsg = $state('');
  let newPw = $state('');
  async function open(u: User) {
    sel = u;
    detailMsg = '';
    newPw = '';
    detailOpen = true;
    const [gs, cs] = await Promise.all([
      api.get<{ effective_groups: string[] }>(`/users/${u.id}/groups`),
      api.get<Page<Credential>>(`/users/${u.id}/credentials`)
    ]);
    selGroups = gs.effective_groups;
    creds = cs.data;
  }
  const isMe = $derived(sel && session.me?.principal === 'user:' + sel.id);
  async function act(fn: () => Promise<unknown>, msg: string) {
    try {
      await fn();
      detailMsg = msg;
      await load();
      if (sel) sel = users.find((u) => u.id === sel!.id) ?? sel;
      if (sel) creds = (await api.get<Page<Credential>>(`/users/${sel.id}/credentials`)).data;
    } catch (e) {
      detailMsg = (e as Error).message;
    }
  }
  const setStatus = (status: string) => act(() => api.put(`/users/${sel!.id}/status`, { status }), `Account is now ${status}.`);
  const removeCred = (c: Credential) => act(() => api.del(`/users/${sel!.id}/credentials/${c.id}`), `Removed ${c.label || c.type}.`);
  const setPassword = () => act(() => api.put(`/users/${sel!.id}/password`, { password: newPw }).then(() => (newPw = '')), 'Password set. Their sessions were signed out.');
  async function remove() {
    if (!sel || !confirm(`Delete ${sel.username}? Their access and API keys are removed too.`)) return;
    await act(() => api.del(`/users/${sel!.id}`), 'Deleted.');
    detailOpen = false;
  }
  const kind: Record<string, string> = { password: 'Password', totp: 'Authenticator app', webauthn: 'Passkey', recovery: 'Recovery codes', app_password: 'App password' };
</script>

<div class="page-head">
  <div><h1>People</h1><p>Everyone who can sign in. Give access through groups when you can.</p></div>
  <button type="button" onclick={() => (addOpen = true)}>Add a person</button>
</div>

{#if error}<div class="notice bad">{error}</div>{/if}
<input class="search" type="search" placeholder="Search name, username or email" bind:value={q} oninput={search} />

<div class="card list">
  {#if users.length === 0}
    <div class="empty"><strong>{q ? 'No matches' : 'Nobody yet'}</strong>{q ? 'Try another search.' : 'Add the people who should use your services.'}</div>
  {:else}
    <table>
      <thead><tr><th>Name</th><th>Email</th><th>Status</th><th>Last sign-in</th></tr></thead>
      <tbody>
        {#each users as u (u.id)}
          <tr class="clickable" onclick={() => open(u)}>
            <td><strong>{u.display_name}</strong>{#if u.display_name !== u.username}<span class="faint"> @{u.username}</span>{/if}</td>
            <td class="muted">{u.email ?? '—'}</td>
            <td><Status status={u.status} /></td>
            <td class="muted">{ago(u.last_login_at)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</div>

<Modal title="Add a person" bind:open={addOpen}>
  <form onsubmit={(e) => { e.preventDefault(); add(); }}>
    <label for="un">Username</label>
    <input id="un" required autocomplete="off" bind:value={form.username} />
    {#if addErr?.field('username')}<div class="field-error">{addErr.field('username')}</div>{/if}
    <label for="dn">Name <span class="hint">(optional)</span></label>
    <input id="dn" bind:value={form.display_name} />
    <label for="em">Email <span class="hint">(optional)</span></label>
    <input id="em" type="email" bind:value={form.email} />
    {#if addErr?.field('email')}<div class="field-error">{addErr.field('email')}</div>{/if}
    {#if groups.length}
      <div class="lbl">Groups</div>
      <div class="row">{#each groups as gr}<label class="check"><input type="checkbox" value={gr.slug} bind:group={form.groups} /> {gr.name}</label>{/each}</div>
    {/if}
    <label for="pw">Starting password <span class="hint">(optional, 10+ characters; they can change it)</span></label>
    <input id="pw" type="password" autocomplete="new-password" bind:value={form.password} />
    {#if addErr?.field('password')}<div class="field-error">{addErr.field('password')}</div>{/if}
    {#if addErr && !addErr.problem.errors}<div class="notice bad">{addErr.message}</div>{/if}
    <div class="row actions"><span class="spacer"></span><button class="ghost" type="button" onclick={() => (addOpen = false)}>Cancel</button><button disabled={busy}>Add</button></div>
  </form>
</Modal>

<Modal title={sel?.display_name ?? ''} bind:open={detailOpen} wide>
  {#if sel}
    {#if detailMsg}<p class="notice ok">{detailMsg}</p>{/if}
    <dl class="kv">
      <dt>Username</dt><dd>{sel.username}</dd>
      <dt>Email</dt><dd>{sel.email ?? '—'}</dd>
      <dt>Status</dt><dd><Status status={sel.status} /></dd>
      <dt>Groups</dt><dd>{selGroups.length ? selGroups.join(', ') : 'none'}</dd>
      <dt>Last sign-in</dt><dd>{ago(sel.last_login_at)}</dd>
    </dl>

    <h2 class="sec">Sign-in methods</h2>
    {#if creds.length === 0}<p class="muted">No way to sign in yet — set a password below.</p>{/if}
    <table>
      <tbody>
        {#each creds as c}
          <tr><td>{kind[c.type] ?? c.type}</td><td class="muted">{c.label}</td><td class="muted">{c.last_used_at ? 'used ' + ago(c.last_used_at) : ''}</td>
            <td style="text-align:right">{#if c.type !== 'password'}<button class="ghost small" type="button" onclick={() => removeCred(c)}>Remove</button>{/if}</td></tr>
        {/each}
      </tbody>
    </table>

    <h2 class="sec">Set a new password</h2>
    <div class="row"><input type="password" autocomplete="new-password" placeholder="10+ characters" bind:value={newPw} style="flex:1;min-width:200px" />
      <button class="ghost" type="button" disabled={newPw.length < 10} onclick={setPassword}>Set password</button></div>

    <div class="row actions">
      {#if !isMe}
        {#if sel.status === 'active'}<button class="ghost" type="button" onclick={() => setStatus('disabled')}>Disable account</button>
        {:else}<button class="ghost" type="button" onclick={() => setStatus('active')}>Enable account</button>{/if}
        <span class="spacer"></span><button class="danger" type="button" onclick={remove}>Delete</button>
      {:else}<span class="faint">This is you. Manage your own sign-in methods on your <a href="/account">account page</a>.</span>{/if}
    </div>
  {/if}
</Modal>

<style>
  .search { max-width: 360px; margin-bottom: 14px; }
  .list { padding: 0; overflow-x: auto; }
  .sec { margin-top: 22px; }
  label.check { display: inline-flex; gap: 6px; font-weight: 500; margin: 6px 14px 6px 0; }
  label.check input { width: auto; }
  .actions { margin-top: 20px; }
</style>
