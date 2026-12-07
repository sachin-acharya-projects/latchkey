<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Copy from '#lib/Copy.svelte';
  import { api, ApiError, type App, type Page } from '#lib/api.ts';

  type OIDC = { client_id: string; client_secret?: string; public: boolean; redirect_uris: string[]; issuer: string; discovery_url: string;
    authorization_endpoint: string; token_endpoint: string; userinfo_endpoint: string; scopes: string };
  type Rule = { name: string; paths: string[]; mode: string; verifier?: string; require_header?: string; zones?: string[] };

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
      { slug: 'viewer', name: 'Viewer', description: 'Use the app', actions: [`${slug}:view`] },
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
  let sel = $state<App | null>(null);
  let tab = $state<'overview' | 'roles' | 'signin' | 'rules'>('overview');
  let open = $state(false);
  let oidc = $state<OIDC | null>(null);
  let rules = $state<Rule[]>([]);
  let msg = $state('');
  let hostsText = $state('');
  let redirectText = $state('');
  let isPublic = $state(false);
  let newRole = $state({ slug: '', actions: '' });

  async function show(a: App, t: typeof tab = 'overview') {
    tab = t;
    msg = '';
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
      msg = ok;
      if (sel) await show(sel, tab);
      msg = ok;
    } catch (e) {
      msg = (e as Error).message;
    }
  }
  const saveHosts = () => run(() => api.put(`/apps/${sel!.slug}/hosts`, { hosts: lines(hostsText) }), 'Addresses saved.');
  async function saveOIDC() {
    try {
      const o = await api.put<OIDC>(`/apps/${sel!.slug}/oidc`, { redirect_uris: lines(redirectText), public: isPublic });
      oidc = o;
      msg = o.client_secret ? 'Single sign-on is set up. Copy the client secret now — it is shown only once.' : 'Saved.';
    } catch (e) {
      msg = (e as Error).message;
    }
  }
  async function rotate() {
    if (!confirm('Issue a new client secret? The old one stops working immediately.')) return;
    const r = await api.post<{ client_secret: string }>(`/apps/${sel!.slug}/oidc/secret`);
    oidc = { ...oidc!, client_secret: r.client_secret };
    msg = 'New secret issued. Copy it now — it is shown only once.';
  }
  const addRole = () =>
    run(() => api.put(`/apps/${sel!.slug}/roles/${newRole.slug}`, { name: newRole.slug,
      actions: newRole.actions.split(/[\s,]+/).filter(Boolean).map((x) => (x.includes(':') ? x : `${sel!.slug}:${x}`)) })
      .then(() => (newRole = { slug: '', actions: '' })), 'Role saved.');
  async function del() {
    if (!sel || !confirm(`Delete ${sel.name}? Its access rules and sign-in settings are removed.`)) return;
    await api.del('/apps/' + sel.slug);
    open = false;
    await load();
  }
  const modeText: Record<string, string> = { public: 'no sign-in', latchkey_token: 'Latchkey API key', app_native: "the app's own login", session: 'browser sign-in' };
  const caddyLabel = 'caddy.import: latchkey-auth';
</script>

<div class="page-head">
  <div><h1>Services</h1><p>Each service you protect, how people sign in to it, and its roles.</p></div>
  <button type="button" onclick={() => (addOpen = true)}>Add a service</button>
</div>
{#if error}<div class="notice bad">{error}</div>{/if}

{#if apps.length === 0}
  <div class="card empty"><strong>No services yet</strong>Add Jellyfin, Grafana, Gitea… then decide who can use them under Access.</div>
{:else}
  <div class="grid">
    {#each apps as a (a.id)}
      <button type="button" class="card tile" onclick={() => show(a)}>
        <strong>{a.name}</strong>
        <span class="muted">{a.category || a.slug}</span>
        {#if !a.enabled}<span class="badge bad">off</span>{/if}
      </button>
    {/each}
  </div>
{/if}

<Modal title="Add a service" bind:open={addOpen}>
  <form onsubmit={(e) => { e.preventDefault(); add(); }}>
    <label for="an">Name</label>
    <input id="an" required placeholder="Jellyfin" bind:value={form.name} oninput={() => { if (!slugTouched) form.slug = slugify(form.name); }} />
    <label for="as">ID <span class="hint">(used in rules and the CLI; can't be changed later)</span></label>
    <input id="as" bind:value={form.slug} oninput={() => (slugTouched = true)} />
    {#if addErr?.field('slug')}<div class="field-error">{addErr.field('slug')}</div>{/if}
    <label for="ah">Address <span class="hint">(for the Caddy gate, e.g. jellyfin.example.com; optional for single sign-on only)</span></label>
    <input id="ah" placeholder="jellyfin.example.com" bind:value={form.host} />
    {#if addErr?.field('hosts')}<div class="field-error">{addErr.field('hosts')}</div>{/if}
    <label for="ac">Category <span class="hint">(optional)</span></label>
    <input id="ac" placeholder="Media" bind:value={form.category} />
    <div class="lbl">Roles</div>
    <label class="check"><input type="radio" value="user" bind:group={form.roles} /> One role: people can use it or not</label>
    <label class="check"><input type="radio" value="viewer-admin" bind:group={form.roles} /> Viewer and Admin</label>
    {#if addErr && !addErr.problem.errors}<div class="notice bad">{addErr.message}</div>{/if}
    <div class="row actions"><span class="spacer"></span><button class="ghost" type="button" onclick={() => (addOpen = false)}>Cancel</button><button>Add</button></div>
  </form>
</Modal>

<Modal title={sel?.name ?? ''} bind:open wide>
  {#if sel}
    <div class="tabs">
      {#each [['overview', 'Overview'], ['roles', 'Roles'], ['signin', 'Sign-in setup'], ['rules', 'Route rules']] as [k, label]}
        <button type="button" class:active={tab === k} onclick={() => { tab = k as typeof tab; msg = ''; }}>{label}</button>
      {/each}
    </div>
    {#if msg}<p class="notice {msg.includes('shown only once') || msg.endsWith('saved.') || msg.startsWith('Saved') ? 'ok' : 'warn'}">{msg}</p>{/if}

    {#if tab === 'overview'}
      <label for="hosts">Addresses <span class="hint">(one per line; requests to these go through the Latchkey gate)</span></label>
      <textarea id="hosts" rows="3" bind:value={hostsText}></textarea>
      <div class="row actions"><button class="ghost" type="button" onclick={saveHosts}>Save addresses</button><span class="spacer"></span>
        <button class="danger" type="button" onclick={del}>Delete service</button></div>
      <p class="faint">ID: <code>{sel.slug}</code> · decide who can use it under Access.</p>

    {:else if tab === 'roles'}
      <table><tbody>
        {#each sel.roles ?? [] as r}<tr><td><strong>{r.name}</strong></td><td class="muted">{r.description}</td><td><code>{r.actions.length ? r.actions.join(', ') : sel.slug + ':access'}</code></td></tr>{/each}
      </tbody></table>
      <h2 class="sec">Add or change a role</h2>
      <div class="row"><input placeholder="role, e.g. editor" bind:value={newRole.slug} style="width:180px" />
        <input placeholder="actions, e.g. view edit" bind:value={newRole.actions} style="flex:1;min-width:180px" />
        <button class="ghost" type="button" disabled={!newRole.slug} onclick={addRole}>Save role</button></div>
      <p class="faint">Apps receive the role names in the <code>groups</code> claim (single sign-on) or the <code>Remote-Groups</code> header (gate).</p>

    {:else if tab === 'signin'}
      <h2>Option A — the Latchkey gate (any web app)</h2>
      <p class="muted">Add this label to the service in your Docker Compose file. People are asked to sign in before they reach the app.</p>
      <Copy value={caddyLabel} />
      {#if !(sel.hosts ?? []).length}<p class="notice warn">Add the service's address under Overview first.</p>{/if}

      <h2 class="sec">Option B — single sign-on (apps with OpenID Connect / OAuth)</h2>
      <label for="ru">Redirect URL <span class="hint">(from the app's SSO settings; one per line)</span></label>
      <textarea id="ru" rows="2" placeholder="https://grafana.example.com/login/generic_oauth" bind:value={redirectText}></textarea>
      <label class="check"><input type="checkbox" bind:checked={isPublic} /> Public app (mobile, desktop or browser-only app with no secret)</label>
      <div class="row"><button type="button" disabled={!lines(redirectText).length} onclick={saveOIDC}>{oidc ? 'Save' : 'Set up single sign-on'}</button>
        {#if oidc && !oidc.public}<button class="ghost" type="button" onclick={rotate}>New client secret</button>{/if}</div>
      {#if oidc}
        <dl class="kv settings">
          <dt>Client ID</dt><dd><Copy value={oidc.client_id} /></dd>
          {#if oidc.client_secret}<dt>Client secret</dt><dd><Copy value={oidc.client_secret} secret /></dd>{/if}
          <dt>Discovery / issuer</dt><dd><Copy value={oidc.discovery_url} /></dd>
          <dt>Authorization URL</dt><dd><Copy value={oidc.authorization_endpoint} /></dd>
          <dt>Token URL</dt><dd><Copy value={oidc.token_endpoint} /></dd>
          <dt>Userinfo URL</dt><dd><Copy value={oidc.userinfo_endpoint} /></dd>
          <dt>Scopes</dt><dd><code>openid profile email groups</code></dd>
          <dt>Username claim</dt><dd><code>preferred_username</code></dd>
        </dl>
      {/if}

    {:else if tab === 'rules'}
      <p class="muted">Rules for requests that don't come from a browser (command-line tools, git, mobile apps). Everything else uses browser sign-in.</p>
      {#if rules.length === 0}<p class="faint">No rules — every request needs browser sign-in.</p>
      {:else}
        <table><thead><tr><th>Rule</th><th>Paths</th><th>Access with</th></tr></thead><tbody>
          {#each rules as r}<tr><td>{r.name}</td><td><code>{r.paths.join(' ')}</code></td><td>{modeText[r.mode] ?? r.mode}{r.zones?.length ? ' · only from ' + r.zones.join(', ') : ''}</td></tr>{/each}
        </tbody></table>
      {/if}
      <p class="faint">Edit with the CLI: <code>latch apps rules {sel.slug} -f rules.yaml</code> (examples in <code>examples/route-rules/</code>).</p>
    {/if}
  {/if}
</Modal>

<style>
  .tile { display: flex; flex-direction: column; align-items: flex-start; gap: 4px; text-align: left; color: var(--fg); font-weight: 400; background: var(--surface); border: 1px solid var(--line); }
  .tile:hover { border-color: var(--accent); }
  label.check { display: flex; gap: 8px; font-weight: 500; margin: 8px 0; }
  label.check input { width: auto; }
  .actions { margin-top: 14px; }
  .sec { margin-top: 26px; }
  .settings { margin-top: 16px; }
</style>
