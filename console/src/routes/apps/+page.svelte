<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Copy from '#lib/Copy.svelte';
  import Icon from '#lib/Icon.svelte';
  import { api, ApiError, type App, type Page } from '#lib/api.ts';

  type OIDC = { client_id: string; client_secret?: string; public: boolean; redirect_uris: string[]; issuer: string; discovery_url: string;
    authorization_endpoint: string; token_endpoint: string; userinfo_endpoint: string };
  type Rule = { name: string; paths: string[]; mode: string; zones?: string[] };

  let apps = $state<App[]>([]);
  let error = $state('');
  async function load() {
    try {
      apps = (await api.get<Page<App>>('/apps')).data.filter((a) => a.slug !== 'latchkey');
    } catch (e) {
      error = (e as Error).message;
    }
  }
  onMount(load);
  const tints = ['#0a84ff', '#30b0c7', '#34c759', '#ff9500', '#ff2d55', '#af52de', '#5856d6', '#ff3b30'];
  const tint = (s: string) => tints[[...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 0) % tints.length];

  // ---- add ----
  const slugify = (s: string) => s.toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 63);
  let addOpen = $state(false);
  let form = $state({ name: '', slug: '', host: '', category: '', roles: 'user' as 'user' | 'viewer-admin' });
  let slugTouched = $state(false);
  let addErr = $state<ApiError | null>(null);
  async function add() {
    addErr = null;
    const slug = form.slug || slugify(form.name);
    const roles = form.roles === 'user' ? [] : [
      { slug: 'viewer', name: 'Viewer', description: 'Can use the app', actions: [`${slug}:view`] },
      { slug: 'admin', name: 'Admin', description: 'Full control', actions: [`${slug}:*`] }
    ];
    try {
      await api.post('/apps', { slug, name: form.name, hosts: form.host ? [form.host.trim()] : [], category: form.category, roles });
      addOpen = false;
      await load();
      const created = apps.find((a) => a.slug === slug);
      form = { name: '', slug: '', host: '', category: '', roles: 'user' };
      slugTouched = false;
      if (created) show(created, 'signin');
    } catch (e) {
      addErr = e as ApiError;
    }
  }

  // ---- detail ----
  type Tab = 'overview' | 'roles' | 'signin' | 'rules';
  let sel = $state<App | null>(null);
  let tab = $state<Tab>('overview');
  let open = $state(false);
  let oidc = $state<OIDC | null>(null);
  let rules = $state<Rule[]>([]);
  let msg = $state<{ text: string; ok: boolean } | null>(null);
  let hostsText = $state('');
  let redirectText = $state('');
  let isPublic = $state(false);
  let newRole = $state({ slug: '', actions: '' });

  async function show(a: App, t: Tab = 'overview') {
    tab = t;
    open = true;
    sel = await api.get<App>('/apps/' + a.slug);
    hostsText = (sel.hosts ?? []).join('\n');
    oidc = await api.get<OIDC>(`/apps/${a.slug}/oidc`).catch(() => null);
    redirectText = oidc?.redirect_uris.join('\n') ?? '';
    isPublic = oidc?.public ?? false;
    rules = (await api.get<{ rules: Rule[] }>(`/apps/${a.slug}/route-rules`)).rules;
  }
  const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean);
  async function run(fn: () => Promise<unknown>, ok: string) {
    try {
      await fn();
      if (sel) await show(sel, tab);
      msg = { text: ok, ok: true };
    } catch (e) {
      msg = { text: (e as Error).message, ok: false };
    }
  }
  const saveHosts = () => run(() => api.put(`/apps/${sel!.slug}/hosts`, { hosts: lines(hostsText) }), 'Addresses saved.');
  async function saveOIDC() {
    try {
      const o = await api.put<OIDC>(`/apps/${sel!.slug}/oidc`, { redirect_uris: lines(redirectText), public: isPublic });
      oidc = o;
      msg = o.client_secret ? { text: 'Single sign-on is ready. Copy the client secret now — it is shown only once.', ok: true } : { text: 'Saved.', ok: true };
    } catch (e) {
      msg = { text: (e as Error).message, ok: false };
    }
  }
  async function rotate() {
    if (!confirm('Issue a new client secret? The old one stops working immediately.')) return;
    const r = await api.post<{ client_secret: string }>(`/apps/${sel!.slug}/oidc/secret`);
    oidc = { ...oidc!, client_secret: r.client_secret };
    msg = { text: 'New secret issued. Copy it now — it is shown only once.', ok: true };
  }
  const addRole = () => run(() => api.put(`/apps/${sel!.slug}/roles/${newRole.slug}`, { name: newRole.slug,
    actions: newRole.actions.split(/[\s,]+/).filter(Boolean).map((x) => (x.includes(':') ? x : `${sel!.slug}:${x}`)) })
    .then(() => (newRole = { slug: '', actions: '' })), 'Role saved.');
  async function del() {
    if (!sel || !confirm(`Delete ${sel.name}? Its access rules and sign-in settings are removed.`)) return;
    await api.del('/apps/' + sel.slug);
    open = false;
    await load();
  }
  const modeText: Record<string, string> = { public: 'No sign-in', latchkey_token: 'Latchkey API key', app_native: "App's own login", session: 'Browser sign-in' };
  const tabs: [Tab, string][] = [['overview', 'Overview'], ['roles', 'Roles'], ['signin', 'Sign-in'], ['rules', 'Route rules']];
</script>

<header class="page-head">
  <div><h1>Services</h1><p>Each service you protect, how people sign in to it, and its roles.</p></div>
  <button type="button" onclick={() => (addOpen = true)}><Icon name="plus" size={17} stroke={2.2} /> Add service</button>
</header>
{#if error}<div class="notice red">{error}</div>{/if}

<div class="group">
  {#each apps as a (a.id)}
    <button type="button" class="item has-avatar" onclick={() => show(a)}>
      <span class="atile" style="background:{tint(a.slug)}">{a.name.slice(0, 1).toUpperCase()}</span>
      <span class="text"><span class="title">{a.name}</span><span class="sub">{a.category || a.slug}</span></span>
      {#if !a.enabled}<span class="badge red">Off</span>{/if}
      <span class="chev"><Icon name="chevron" size={16} /></span>
    </button>
  {:else}
    <div class="empty"><Icon name="apps" size={36} stroke={1.4} /><strong>No services yet</strong>Add Jellyfin, Grafana, Gitea… then decide who can use them under Access.</div>
  {/each}
</div>

<Modal title="New service" bind:open={addOpen}>
  <form id="add-app" onsubmit={(e) => { e.preventDefault(); add(); }}>
    <label class="field"><span>Name</span><input id="an" required placeholder="Jellyfin" bind:value={form.name} oninput={() => { if (!slugTouched) form.slug = slugify(form.name); }} /></label>
    <label class="field"><span>ID <span class="hint">used in rules and the CLI · can't be changed later</span></span><input id="as" bind:value={form.slug} oninput={() => (slugTouched = true)} />
      {#if addErr?.field('slug')}<span class="error">{addErr.field('slug')}</span>{/if}</label>
    <label class="field"><span>Address <span class="hint">for the Latchkey gate · optional for single sign-on only</span></span><input id="ah" placeholder="jellyfin.example.com" bind:value={form.host} />
      {#if addErr?.field('hosts')}<span class="error">{addErr.field('hosts')}</span>{/if}</label>
    <label class="field"><span>Category <span class="hint">optional</span></span><input id="ac" placeholder="Media" bind:value={form.category} /></label>
    <div class="field"><span class="label">Roles</span>
      <div class="group roles">
        <label class="item check"><input type="radio" value="user" bind:group={form.roles} /><span>One role<small>People can use it or not</small></span></label>
        <label class="item check"><input type="radio" value="viewer-admin" bind:group={form.roles} /><span>Viewer and Admin<small>Two levels of access</small></span></label>
      </div></div>
    {#if addErr && !addErr.problem.errors}<div class="notice red">{addErr.message}</div>{/if}
  </form>
  {#snippet footer()}
    <button class="secondary" type="button" onclick={() => (addOpen = false)}>Cancel</button>
    <button type="submit" form="add-app">Add</button>
  {/snippet}
</Modal>

<Modal title={sel?.name ?? ''} bind:open wide>
  {#if sel}
    <div class="segmented tabs" role="tablist">
      {#each tabs as [k, l]}<button type="button" class:on={tab === k} onclick={() => { tab = k; msg = null; }}>{l}</button>{/each}
    </div>
    {#if msg}<div class="notice {msg.ok ? 'green' : 'red'}">{msg.text}</div>{/if}

    {#if tab === 'overview'}
      <label class="field"><span>Addresses <span class="hint">one per line · requests to these pass through the Latchkey gate</span></span>
        <textarea id="hosts" rows="3" bind:value={hostsText}></textarea></label>
      <div class="row"><button class="secondary" type="button" onclick={saveHosts}>Save addresses</button><span class="spacer"></span>
        <button class="destructive" type="button" onclick={del}><Icon name="trash" size={16} /> Delete service</button></div>
      <p class="tertiary small note">ID <code>{sel.slug}</code> · decide who can use it under Access.</p>

    {:else if tab === 'roles'}
      <div class="group">
        {#each sel.roles ?? [] as r}
          <div class="item"><span class="text"><span class="title">{r.name}</span><span class="sub">{r.description || 'No description'}</span></span>
            <code class="secondary">{r.actions.length ? r.actions.join(', ') : sel.slug + ':access'}</code></div>
        {/each}
      </div>
      <h3>Add or change a role</h3>
      <div class="row"><input placeholder="Role, e.g. editor" bind:value={newRole.slug} style="width:180px" />
        <input placeholder="Actions, e.g. view edit" bind:value={newRole.actions} style="flex:1;min-width:180px" />
        <button class="secondary" type="button" disabled={!newRole.slug} onclick={addRole}>Save role</button></div>
      <p class="tertiary small note">Apps receive role names in the <code>groups</code> claim (single sign-on) or the <code>Remote-Groups</code> header (gate).</p>

    {:else if tab === 'signin'}
      <h3>Option A · Latchkey gate (any web app)</h3>
      <div class="group pad">
        <p class="secondary small gap">Add this label to the service in Docker Compose. People sign in before they reach it.</p>
        <Copy value="caddy.import: latchkey-auth" />
        {#if !(sel.hosts ?? []).length}<p class="error gap-top">Add the service's address under Overview first.</p>{/if}
      </div>

      <h3>Option B · Single sign-on (OpenID Connect / OAuth)</h3>
      <div class="group pad">
        <label class="field"><span>Redirect URL <span class="hint">from the app's SSO settings · one per line</span></span>
          <textarea id="ru" rows="2" placeholder="https://grafana.example.com/login/generic_oauth" bind:value={redirectText}></textarea></label>
        <label class="check"><input type="checkbox" bind:checked={isPublic} /><span>Public app<small>Mobile, desktop or browser-only app without a secret</small></span></label>
        <div class="row gap-top"><button type="button" disabled={!lines(redirectText).length} onclick={saveOIDC}>{oidc ? 'Save' : 'Set up single sign-on'}</button>
          {#if oidc && !oidc.public}<button class="secondary" type="button" onclick={rotate}>New client secret</button>{/if}</div>
      </div>
      {#if oidc}
        <h3>Settings for the app</h3>
        <div class="group settings">
          <div class="item"><span class="k">Client ID</span><Copy value={oidc.client_id} /></div>
          {#if oidc.client_secret}<div class="item"><span class="k">Client secret</span><Copy value={oidc.client_secret} secret /></div>{/if}
          <div class="item"><span class="k">Discovery URL</span><Copy value={oidc.discovery_url} /></div>
          <div class="item"><span class="k">Authorization URL</span><Copy value={oidc.authorization_endpoint} /></div>
          <div class="item"><span class="k">Token URL</span><Copy value={oidc.token_endpoint} /></div>
          <div class="item"><span class="k">Userinfo URL</span><Copy value={oidc.userinfo_endpoint} /></div>
          <div class="item"><span class="k">Scopes</span><code>openid profile email groups</code></div>
          <div class="item"><span class="k">Username claim</span><code>preferred_username</code></div>
        </div>
      {/if}

    {:else if tab === 'rules'}
      <p class="secondary small gap">For requests that aren't from a browser — command-line tools, git, mobile apps. Everything else uses browser sign-in.</p>
      <div class="group">
        {#each rules as r}
          <div class="item"><span class="text"><span class="title">{r.name}</span><span class="sub"><code>{r.paths.join('  ')}</code></span></span>
            <span class="badge blue">{modeText[r.mode] ?? r.mode}</span>{#if r.zones?.length}<span class="badge">{r.zones.join(', ')}</span>{/if}</div>
        {:else}
          <div class="item"><span class="secondary">No rules — every request needs browser sign-in.</span></div>
        {/each}
      </div>
      <p class="tertiary small note">Edit with the CLI: <code>latch apps rules {sel.slug} -f rules.yaml</code></p>
    {/if}
  {/if}
</Modal>

<style>
  .atile { width: 40px; height: 40px; border-radius: 11px; color: #fff; font-weight: 650; font-size: 18px; display: inline-flex; align-items: center; justify-content: center; flex: none;
    box-shadow: inset 0 -12px 18px rgba(0, 0, 0, 0.12); }
  .roles .check { padding: var(--s3) var(--s4); align-items: center; }
  .tabs { margin-bottom: var(--s5); }
  .pad { padding: var(--s4); }
  .gap { margin-bottom: var(--s3); }
  .gap-top { margin-top: var(--s3); }
  .note { margin-top: var(--s4); padding-left: 2px; }
  .settings .item { justify-content: space-between; }
  .k { color: var(--secondary); font-size: 14px; flex: none; min-width: 140px; }
  h3 { margin-top: var(--s6); }
</style>
