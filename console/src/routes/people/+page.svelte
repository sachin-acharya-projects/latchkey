<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Status from '#lib/Status.svelte';
  import Avatar from '#lib/Avatar.svelte';
  import Icon from '#lib/Icon.svelte';
  import { api, upload, ApiError, ago, type User, type Group, type Credential, type Page } from '#lib/api.ts';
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
  const search = () => { clearTimeout(t); t = setTimeout(load, 200); };
  const fullName = (u: User) => u.display_name || [u.given_name, u.family_name].filter(Boolean).join(' ') || u.username;
  const sorted = $derived([...users].sort((a, b) => fullName(a).localeCompare(fullName(b))));

  // ---- add ----
  let addOpen = $state(false);
  const blank = () => ({ given: '', family: '', username: '', email: '', password: '', groups: [] as string[] });
  let form = $state(blank());
  let userTouched = $state(false);
  let addErr = $state<ApiError | null>(null);
  let busy = $state(false);
  const suggest = () => { if (!userTouched) form.username = form.given.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]/g, ''); };
  async function add() {
    busy = true;
    addErr = null;
    try {
      const display = [form.given, form.family].filter(Boolean).join(' ');
      const u = await api.post<User>('/users', { username: form.username, email: form.email, display_name: display,
        given_name: form.given, family_name: form.family });
      for (const gr of form.groups) await api.put(`/groups/${gr}/members/${u.id}`);
      if (form.password) await api.put(`/users/${u.id}/password`, { password: form.password });
      addOpen = false;
      form = blank();
      userTouched = false;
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
  let msg = $state<{ text: string; ok: boolean } | null>(null);
  let edit = $state({ given: '', family: '', email: '' });
  let newPw = $state('');
  let fileInput = $state<HTMLInputElement>();

  async function refreshSel(id: string) {
    await load();
    sel = users.find((u) => u.id === id) ?? (await api.get<User>('/users/' + id));
  }
  async function open(u: User) {
    sel = u;
    msg = null;
    newPw = '';
    edit = { given: u.given_name, family: u.family_name, email: u.email ?? '' };
    detailOpen = true;
    const [gs, cs] = await Promise.all([
      api.get<{ effective_groups: string[] }>(`/users/${u.id}/groups`),
      api.get<Page<Credential>>(`/users/${u.id}/credentials`)
    ]);
    selGroups = gs.effective_groups;
    creds = cs.data;
  }
  const isMe = $derived(!!sel && session.me?.principal === 'user:' + sel.id);
  async function act(fn: () => Promise<unknown>, ok: string) {
    if (!sel) return;
    try {
      await fn();
      await refreshSel(sel.id);
      creds = (await api.get<Page<Credential>>(`/users/${sel.id}/credentials`)).data;
      msg = { text: ok, ok: true };
    } catch (e) {
      msg = { text: (e as Error).message, ok: false };
    }
  }
  const saveDetails = () => act(() => api.patch(`/users/${sel!.id}`, { version: sel!.version, given_name: edit.given, family_name: edit.family,
    display_name: [edit.given, edit.family].filter(Boolean).join(' ') || sel!.username, email: edit.email }), 'Saved.');
  const setStatus = (status: string) => act(() => api.put(`/users/${sel!.id}/status`, { status }), status === 'active' ? 'Account enabled.' : 'Account disabled. Their sessions and keys stop working.');
  const removeCred = (c: Credential) => act(() => api.del(`/users/${sel!.id}/credentials/${c.id}`), `Removed ${c.label || kind[c.type]}.`);
  const setPassword = () => act(() => api.put(`/users/${sel!.id}/password`, { password: newPw }).then(() => (newPw = '')), 'Password set. Their other sessions were signed out.');
  const setPhoto = (f: File) => act(() => upload(`/users/${sel!.id}/avatar`, f), 'Photo updated.');
  const removePhoto = () => act(() => api.del(`/users/${sel!.id}/avatar`), 'Photo removed.');
  async function remove() {
    if (!sel || !confirm(`Delete ${fullName(sel)}? Their access and API keys are removed too.`)) return;
    await api.del(`/users/${sel.id}`);
    detailOpen = false;
    await load();
  }
  const kind: Record<string, string> = { password: 'Password', totp: 'Authenticator app', webauthn: 'Passkey', recovery: 'Recovery codes', app_password: 'App password' };
  const kindIcon = { password: 'lock', totp: 'clock', webauthn: 'key', recovery: 'shield', app_password: 'key' } as const;
</script>

<header class="page-head">
  <div><h1>People</h1><p>Everyone who can sign in. Give access through groups when you can.</p></div>
  <button type="button" onclick={() => (addOpen = true)}><Icon name="userplus" size={17} /> Add person</button>
</header>

{#if error}<div class="notice red">{error}</div>{/if}

<label class="search"><Icon name="search" size={17} /><input type="search" placeholder="Search" bind:value={q} oninput={search} aria-label="Search people" /></label>

<div class="group">
  {#each sorted as u (u.id)}
    <button type="button" class="item has-avatar" onclick={() => open(u)}>
      <Avatar name={fullName(u)} src={u.avatar_url} size={40} />
      <span class="text">
        <span class="title">{fullName(u)}</span>
        <span class="sub">@{u.username}{u.email ? ' · ' + u.email : ''}</span>
      </span>
      {#if u.status !== 'active'}<Status status={u.status} />{/if}
      <span class="meta">{u.last_login_at ? 'Signed in ' + ago(u.last_login_at) : 'Never signed in'}</span>
      <span class="chev"><Icon name="chevron" size={16} /></span>
    </button>
  {:else}
    <div class="empty"><Icon name="person" size={36} stroke={1.4} /><strong>{q ? 'No matches' : 'Nobody yet'}</strong>{q ? 'Try a different search.' : 'Add the people who should use your services.'}</div>
  {/each}
</div>

<Modal title="New person" bind:open={addOpen}>
  <form id="add-person" onsubmit={(e) => { e.preventDefault(); add(); }}>
    <div class="two-col">
      <label class="field"><span>First name</span><input id="fn" required autocomplete="off" bind:value={form.given} oninput={suggest} /></label>
      <label class="field"><span>Last name <span class="hint">optional</span></span><input id="ln" autocomplete="off" bind:value={form.family} /></label>
    </div>
    <label class="field"><span>Username <span class="hint">used to sign in</span></span>
      <input id="un" required autocomplete="off" autocapitalize="none" bind:value={form.username} oninput={() => (userTouched = true)} />
      {#if addErr?.field('username')}<span class="error">{addErr.field('username')}</span>{/if}</label>
    <label class="field"><span>Email <span class="hint">optional</span></span><input id="em" type="email" bind:value={form.email} />
      {#if addErr?.field('email')}<span class="error">{addErr.field('email')}</span>{/if}</label>
    {#if groups.length}
      <div class="field"><span class="label">Groups</span>
        <div class="chips">{#each groups as gr}<label class="chip-check"><input type="checkbox" value={gr.slug} bind:group={form.groups} /><span>{gr.name}</span></label>{/each}</div></div>
    {/if}
    <label class="field"><span>Starting password <span class="hint">optional · 10+ characters</span></span>
      <input id="pw" type="password" autocomplete="new-password" bind:value={form.password} />
      {#if addErr?.field('password')}<span class="error">{addErr.field('password')}</span>{/if}</label>
    {#if addErr && !addErr.problem.errors}<div class="notice red">{addErr.message}</div>{/if}
  </form>
  {#snippet footer()}
    <button class="secondary" type="button" onclick={() => (addOpen = false)}>Cancel</button>
    <button type="submit" form="add-person" disabled={busy}>Add</button>
  {/snippet}
</Modal>

<Modal title="" bind:open={detailOpen} wide>
  {#if sel}
    <div class="hero">
      <div class="photo">
        <Avatar name={fullName(sel)} src={sel.avatar_url} size={88} />
        <input bind:this={fileInput} type="file" accept="image/png,image/jpeg,image/webp" hidden
          onchange={(e) => { const f = (e.currentTarget as HTMLInputElement).files?.[0]; if (f) setPhoto(f); }} />
        <button class="icon cam" type="button" title="Change photo" aria-label="Change photo" onclick={() => fileInput?.click()}><Icon name="camera" size={16} /></button>
      </div>
      <h2>{fullName(sel)}</h2>
      <p class="secondary">@{sel.username}</p>
      <div class="row center"><Status status={sel.status} />{#if sel.avatar_url}<button class="plain small" type="button" onclick={removePhoto}>Remove photo</button>{/if}</div>
    </div>
    {#if msg}<div class="notice {msg.ok ? 'green' : 'red'}">{msg.text}</div>{/if}

    <h3>Details</h3>
    <div class="group pad">
      <div class="two-col">
        <label class="field"><span>First name</span><input bind:value={edit.given} /></label>
        <label class="field"><span>Last name</span><input bind:value={edit.family} /></label>
      </div>
      <label class="field"><span>Email</span><input type="email" bind:value={edit.email} /></label>
      <div class="row"><span class="secondary small">Groups: {selGroups.length ? selGroups.join(', ') : 'none'} · last sign-in {ago(sel.last_login_at)}</span><span class="spacer"></span>
        <button class="secondary small" type="button" onclick={saveDetails}>Save</button></div>
    </div>

    <h3>Sign-in methods</h3>
    <div class="group">
      {#each creds as c}
        <div class="item has-icon">
          <span class="ctile"><Icon name={kindIcon[c.type as keyof typeof kindIcon] ?? 'key'} size={16} stroke={2} /></span>
          <span class="text"><span class="title">{kind[c.type] ?? c.type}</span><span class="sub">{c.label}{c.last_used_at ? ' · used ' + ago(c.last_used_at) : ''}</span></span>
          {#if c.type !== 'password'}<button class="destructive small" type="button" onclick={() => removeCred(c)}>Remove</button>{/if}
        </div>
      {:else}
        <div class="item"><span class="secondary">No way to sign in yet — set a password below.</span></div>
      {/each}
    </div>

    <h3>Password</h3>
    <div class="group pad row">
      <input type="password" autocomplete="new-password" placeholder="New password · 10+ characters" bind:value={newPw} style="flex:1;min-width:200px" />
      <button class="secondary" type="button" disabled={newPw.length < 10} onclick={setPassword}>Set password</button>
    </div>

    {#if isMe}
      <p class="secondary small mine">This is you. Your own sign-in methods are on your <a href="/account">account page</a>.</p>
    {:else}
      <div class="row danger">
        {#if sel.status === 'active'}<button class="secondary" type="button" onclick={() => setStatus('disabled')}>Disable account</button>
        {:else}<button class="secondary" type="button" onclick={() => setStatus('active')}>Enable account</button>{/if}
        <span class="spacer"></span>
        <button class="destructive" type="button" onclick={remove}><Icon name="trash" size={16} /> Delete</button>
      </div>
    {/if}
  {/if}
</Modal>

<style>
  .search { display: flex; align-items: center; gap: var(--s2); max-width: 340px; padding: 0 var(--s3); margin-bottom: var(--s5); background: var(--fill); border-radius: 10px; color: var(--secondary); }
  .search input { background: none !important; border: 0 !important; box-shadow: none !important; padding-left: 0; }
  .chips { display: flex; flex-wrap: wrap; gap: var(--s2); }
  .chip-check { display: inline-flex; align-items: center; gap: var(--s2); padding: 6px var(--s3); border-radius: 99px; background: var(--fill); cursor: pointer; font-size: 14px; }
  .chip-check:has(input:checked) { background: var(--accent-tint); color: var(--accent); }
  .hero { display: flex; flex-direction: column; align-items: center; text-align: center; gap: var(--s1); margin: 0 0 var(--s6); }
  .photo { position: relative; margin-bottom: var(--s3); }
  .cam { position: absolute; right: -2px; bottom: -2px; background: var(--elevated); box-shadow: 0 1px 4px rgba(0, 0, 0, 0.2); color: var(--accent); }
  .center { justify-content: center; margin-top: var(--s2); }
  .pad { padding: var(--s4); }
  .pad .field:last-of-type { margin-bottom: var(--s3); }
  h3 { margin-top: var(--s6); }
  .ctile { width: 28px; height: 28px; border-radius: 8px; background: var(--fill); color: var(--accent); display: inline-flex; align-items: center; justify-content: center; flex: none; }
  .danger, .mine { margin-top: var(--s6); }
</style>
