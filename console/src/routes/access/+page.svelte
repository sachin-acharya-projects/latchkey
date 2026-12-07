<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
  import Avatar from '#lib/Avatar.svelte';
  import Icon from '#lib/Icon.svelte';
  import { api, ApiError, describeGrant, type App, type Matrix, type MatrixGrant, type MatrixRow, type Simulation, type Zone, type Page } from '#lib/api.ts';

  let matrix = $state<Matrix | null>(null);
  let zones = $state<Zone[]>([]);
  let view = $state<'groups' | 'users'>('groups');
  let error = $state('');

  async function load() {
    try {
      matrix = await api.get<Matrix>('/access/matrix');
    } catch (e) {
      error = (e as Error).message;
    }
  }
  onMount(async () => {
    await load();
    zones = (await api.get<Page<Zone>>('/zones').catch(() => ({ data: [] as Zone[] }))).data;
  });

  const rows = $derived(matrix ? (view === 'groups' ? matrix.groups : matrix.users) : []);
  const principal = (r: MatrixRow) => (view === 'groups' ? `group:${r.id}` : `user:${r.id}`);
  const label = (r: MatrixRow) => r.display_name || r.name;

  // ---- grant sheet ----
  let grantOpen = $state(false);
  let g = $state({ row: null as MatrixRow | null, app: '', appName: '', roles: [] as string[], zones: [] as string[], days: 0, mfa: false, deny: false });
  let appRoles = $state<{ slug: string; name: string; description: string }[]>([]);
  let preview = $state<Simulation | null>(null);
  let previewErr = $state('');
  let saving = $state(false);

  async function openGrant(row: MatrixRow, app: { slug: string; name: string }) {
    g = { row, app: app.slug, appName: app.name, roles: [], zones: [], days: 0, mfa: false, deny: false };
    preview = null;
    previewErr = '';
    const a = await api.get<App>('/apps/' + app.slug);
    appRoles = a.roles ?? [];
    if (appRoles.length === 1) g.roles = [appRoles[0].slug];
    grantOpen = true;
  }
  function body() {
    const conditions: Record<string, unknown> = {};
    if (g.zones.length) conditions['network.zone'] = { in: g.zones };
    if (g.mfa) conditions['auth.mfa'] = true;
    return { principal: principal(g.row!), app: g.app, roles: g.deny ? [] : g.roles, deny: g.deny, conditions,
      expires_at: g.days > 0 ? new Date(Date.now() + g.days * 86400000).toISOString() : null };
  }
  let timer: ReturnType<typeof setTimeout>;
  $effect(() => {
    if (!grantOpen) return;
    const b = JSON.stringify(body());
    clearTimeout(timer);
    if (!g.deny && g.roles.length === 0) {
      preview = null;
      return;
    }
    timer = setTimeout(async () => {
      try {
        preview = await api.post<Simulation>('/grants', JSON.parse(b), { dry_run: 'true' });
        previewErr = '';
      } catch (e) {
        previewErr = (e as Error).message;
      }
    }, 250);
  });
  async function saveGrant() {
    saving = true;
    try {
      await api.post('/grants', body());
      grantOpen = false;
      await load();
    } catch (e) {
      previewErr = e instanceof ApiError ? e.message : String(e);
    } finally {
      saving = false;
    }
  }

  // ---- existing grant ----
  let detail = $state<{ row: MatrixRow; app: string; grant: MatrixGrant } | null>(null);
  let detailOpen = $state(false);
  async function removeGrant() {
    if (!detail) return;
    await api.del('/grants/' + detail.grant.id);
    detailOpen = false;
    await load();
  }

  // ---- explain ----
  let explainOpen = $state(false);
  let ex = $state({ user: '', app: '', ip: '' });
  let explanation = $state('');
  function openExplain(user = '', app = '') {
    ex = { user, app, ip: '' };
    explanation = '';
    explainOpen = true;
    if (user && app) explain();
  }
  async function explain() {
    if (!ex.user || !ex.app) return;
    try {
      const d = await api.post<{ explanation: string }>('/access/explain', { subject: 'user:' + ex.user, resource: 'lk:' + ex.app, ip: ex.ip });
      explanation = d.explanation;
    } catch (e) {
      explanation = (e as Error).message;
    }
  }
  const allowed = $derived(explanation.startsWith('ALLOWED'));
</script>

<header class="page-head">
  <div><h1>Access</h1><p>Who can use which service. Click <strong>+</strong> to give access, a pill to change it.</p></div>
  <div class="row">
    <div class="segmented" role="tablist">
      <button type="button" class:on={view === 'groups'} onclick={() => (view = 'groups')}>By group</button>
      <button type="button" class:on={view === 'users'} onclick={() => (view = 'users')}>By person</button>
    </div>
    <button class="secondary" type="button" onclick={() => openExplain()}><Icon name="question" size={17} /> Why…?</button>
  </div>
</header>

{#if error}<div class="notice red">{error}</div>{/if}
{#if matrix && matrix.custom_policies > 0}
  <div class="notice orange"><Icon name="info" size={18} /> {matrix.custom_policies} custom polic{matrix.custom_policies === 1 ? 'y also shapes' : 'ies also shape'} access (for example network or two-step rules). “By person” shows the combined result.</div>
{/if}

{#if matrix}
  {#if rows.length === 0}
    <div class="group"><div class="empty"><Icon name="shield" size={36} stroke={1.4} /><strong>No {view === 'groups' ? 'groups' : 'people'} yet</strong>Create some under {view === 'groups' ? 'Groups' : 'People'}, then give them access here.</div></div>
  {:else}
    <div class="group scroll">
      <table class="matrix">
        <thead><tr><th>{view === 'groups' ? 'Group' : 'Person'}</th>{#each matrix.apps as a}<th>{a.name}</th>{/each}</tr></thead>
        <tbody>
          {#each rows as r (r.id)}
            <tr>
              <th scope="row">
                <span class="who">
                  {#if view === 'users'}<Avatar name={label(r)} src={r.avatar_url} size={30} />{:else}<span class="gtile"><Icon name="people" size={15} stroke={2} /></span>{/if}
                  <span class="wtext"><span class="wname">{label(r)}</span>
                    <span class="wsub">{view === 'groups' ? `${r.members} member${r.members === 1 ? '' : 's'}` : '@' + r.name}</span></span>
                  {#if r.status && r.status !== 'active'}<span class="badge red">{r.status}</span>{/if}
                </span>
              </th>
              {#each matrix.apps as a}
                {@const grants = r.grants[a.slug] ?? []}
                {@const eff = r.access?.[a.slug] ?? []}
                <td>
                  <span class="cell">
                    {#each grants as gr}
                      <button type="button" class="chip" class:deny={gr.effect === 'deny'} title={describeGrant(gr) || 'No conditions'}
                        onclick={() => { detail = { row: r, app: a.name, grant: gr }; detailOpen = true; }}>
                        {#if gr.effect === 'deny'}<Icon name="block" size={13} stroke={2.2} /> Blocked{:else}{gr.roles.join(', ')}{/if}
                        {#if describeGrant(gr)}<Icon name="clock" size={12} stroke={2.2} />{/if}
                      </button>
                    {/each}
                    {#if view === 'users' && grants.length === 0 && eff.length}
                      <button type="button" class="chip inherited" title="Through a group or policy — click for why" onclick={() => openExplain(r.id, a.slug)}>{eff.join(', ')}</button>
                    {/if}
                    {#if grants.length === 0}
                      <button type="button" class="add" aria-label="Give {label(r)} access to {a.name}" onclick={() => openGrant(r, a)}><Icon name="plus" size={14} stroke={2.4} /></button>
                    {/if}
                  </span>
                </td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <p class="legend tertiary small"><Icon name="clock" size={12} stroke={2.2} /> conditions or an expiry · grey pills come from a group or policy</p>
  {/if}
{/if}

<Modal title="Give {g.row ? label(g.row) : ''} access to {g.appName}" bind:open={grantOpen}>
  {#if !g.deny}
    <h3>Role</h3>
    <div class="group opts">
      {#each appRoles as role}
        <label class="item check"><input type="checkbox" value={role.slug} bind:group={g.roles} /><span><strong>{role.name}</strong>{#if role.description}<small>{role.description}</small>{/if}</span></label>
      {/each}
    </div>
    <h3>Conditions</h3>
    <div class="group opts">
      {#each zones as z}
        <label class="item check"><input type="checkbox" value={z.slug} bind:group={g.zones} /><span>Only from {z.name}<small>{z.cidrs.join(', ')}</small></span></label>
      {/each}
      <label class="item check"><input type="checkbox" bind:checked={g.mfa} /><span>Require two-step verification</span></label>
      <div class="item"><span class="text"><span class="title">Expires after</span><span class="sub">0 = never</span></span>
        <input id="days" type="number" min="0" max="3650" bind:value={g.days} style="width:84px" /><span class="secondary">days</span></div>
    </div>
  {/if}
  <div class="group opts">
    <label class="item check"><input type="checkbox" bind:checked={g.deny} /><span>Block instead<small>Wins over any other access, including from groups</small></span></label>
  </div>

  <div class="preview" class:none={!preview}>
    {#if previewErr}<div class="notice red">{previewErr}</div>
    {:else if preview}
      <strong>{preview.gained} {preview.gained === 1 ? 'person gains' : 'people gain'} access · {preview.lost} lose{preview.lost === 1 ? 's' : ''} it</strong>
      {#each (preview.changes ?? []).slice(0, 6) as c}<div class="change"><span>{c.username}</span><span class="secondary">{c.before.join(', ') || 'no access'} → {c.after.join(', ') || 'no access'}</span></div>{/each}
    {:else}<span class="secondary">Choose a role to see who would gain access.</span>{/if}
  </div>
  {#snippet footer()}
    <button class="secondary" type="button" onclick={() => (grantOpen = false)}>Cancel</button>
    <button type="button" class:destructive={g.deny} disabled={saving || (!g.deny && g.roles.length === 0)} onclick={saveGrant}>{g.deny ? 'Block' : 'Give access'}</button>
  {/snippet}
</Modal>

<Modal title="{detail ? label(detail.row) : ''} · {detail?.app ?? ''}" bind:open={detailOpen}>
  {#if detail}
    <div class="group">
      <div class="item"><span class="text"><span class="title">{detail.grant.effect === 'deny' ? 'Blocked' : 'Role'}</span></span><span class="meta">{detail.grant.effect === 'deny' ? 'overrides any other access' : detail.grant.roles.join(', ')}</span></div>
      <div class="item"><span class="text"><span class="title">Conditions</span></span><span class="meta">{describeGrant(detail.grant) || 'None'}</span></div>
    </div>
  {/if}
  {#snippet footer()}
    <button class="secondary" type="button" onclick={() => (detailOpen = false)}>Done</button>
    <button class="destructive" type="button" onclick={removeGrant}>Remove access</button>
  {/snippet}
</Modal>

<Modal title="Why can or can't someone use a service?" bind:open={explainOpen}>
  {#if matrix}
    <label class="field"><span>Person</span>
      <select id="exu" bind:value={ex.user} onchange={explain}><option value="">Choose…</option>{#each matrix.users as u}<option value={u.id}>{label(u)} (@{u.name})</option>{/each}</select></label>
    <label class="field"><span>Service</span>
      <select id="exa" bind:value={ex.app} onchange={explain}><option value="">Choose…</option>{#each matrix.apps as a}<option value={a.slug}>{a.name}</option>{/each}</select></label>
    <label class="field"><span>From IP address <span class="hint">optional, to test network rules</span></span>
      <input id="exip" placeholder="192.168.1.20" bind:value={ex.ip} onchange={explain} /></label>
    {#if explanation}
      <div class="verdict" class:ok={allowed}><Icon name={allowed ? 'check' : 'block'} size={20} stroke={2.2} /><pre class="explain">{explanation}</pre></div>
    {/if}
  {/if}
</Modal>

<style>
  .scroll { overflow-x: auto; }
  .matrix th[scope='row'] { padding: var(--s3) var(--s4); font-size: 14px; color: var(--label); font-weight: 400; }
  .matrix thead th { font-size: 12px; }
  .who { display: flex; align-items: center; gap: var(--s3); }
  .wtext { display: flex; flex-direction: column; line-height: 1.25; }
  .wname { font-weight: 500; white-space: nowrap; }
  .wsub { font-size: 12px; color: var(--secondary); }
  .gtile { width: 30px; height: 30px; border-radius: 9px; background: linear-gradient(180deg, #c77dff, var(--purple)); color: #fff;
    display: inline-flex; align-items: center; justify-content: center; flex: none; }
  .cell { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .chip { min-height: 26px; padding: 0 var(--s3); border-radius: 99px; background: var(--accent-tint); color: var(--accent); font-size: 13px; gap: 5px; }
  .chip:hover { background: var(--accent); color: #fff; }
  .chip.deny { background: var(--red-tint); color: var(--red); }
  .chip.deny:hover { background: var(--red); color: #fff; }
  .chip.inherited { background: var(--fill); color: var(--secondary); }
  .add { width: 26px; min-height: 26px; padding: 0; border-radius: 99px; background: var(--fill); color: var(--secondary); opacity: 0.55; }
  tr:hover .add, .add:focus-visible { opacity: 1; }
  .add:hover { background: var(--accent); color: #fff; }
  .legend { display: flex; align-items: center; gap: 6px; margin-top: var(--s3); padding-left: var(--s2); }
  .opts { margin-bottom: var(--s5); }
  .opts .item { min-height: 48px; }
  .opts .check { padding: var(--s3) var(--s4); align-items: center; }
  .preview { padding: var(--s4); border-radius: var(--r); background: var(--accent-tint); font-size: 14px; display: flex; flex-direction: column; gap: 6px; }
  .preview.none { background: var(--fill); }
  .change { display: flex; justify-content: space-between; gap: var(--s4); }
  .verdict { display: flex; gap: var(--s3); align-items: flex-start; padding: var(--s4); border-radius: var(--r); background: var(--red-tint); color: var(--red); margin-top: var(--s2); }
  .verdict.ok { background: var(--green-tint); color: var(--green); }
  .explain { white-space: pre-wrap; margin: 0; font-size: 13px; color: var(--label); font-family: var(--font); }
</style>
