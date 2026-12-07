<script lang="ts">
  import { onMount } from 'svelte';
  import Modal from '#lib/Modal.svelte';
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
    zones = (await api.get<Page<Zone>>('/zones').catch(() => ({ data: [] }))).data;
  });

  const rows = $derived(matrix ? (view === 'groups' ? matrix.groups : matrix.users) : []);
  const principal = (r: MatrixRow) => (view === 'groups' ? `group:${r.id}` : `user:${r.id}`);

  // ---- grant dialog ----
  let grantOpen = $state(false);
  let g = $state({ row: null as MatrixRow | null, app: '', appName: '', roles: [] as string[], zones: [] as string[], days: 0, mfa: false, deny: false });
  let appRoles: { slug: string; name: string; description: string }[] = $state([]);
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
    return {
      principal: principal(g.row!), app: g.app, roles: g.deny ? [] : g.roles, deny: g.deny, conditions,
      expires_at: g.days > 0 ? new Date(Date.now() + g.days * 86400000).toISOString() : null
    };
  }
  // Live preview of who gains or loses access.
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

  // ---- existing grant dialog ----
  let detail: { row: MatrixRow; app: string; grant: MatrixGrant } | null = $state(null);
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
</script>

<div class="page-head">
  <div>
    <h1>Access</h1>
    <p>Who can use which service. Click an empty cell to give access, a chip to change it.</p>
  </div>
  <div class="row">
    <div class="seg" role="tablist">
      <button type="button" class:on={view === 'groups'} onclick={() => (view = 'groups')}>By group</button>
      <button type="button" class:on={view === 'users'} onclick={() => (view = 'users')}>By person</button>
    </div>
    <button class="ghost" type="button" onclick={() => openExplain()}>Why can or can't someone…?</button>
  </div>
</div>

{#if error}<div class="notice bad">{error}</div>{/if}
{#if matrix && matrix.custom_policies > 0}
  <p class="notice warn">{matrix.custom_policies} custom polic{matrix.custom_policies === 1 ? 'y' : 'ies'} also shape access (e.g. network or MFA rules). "By person" shows the combined result.</p>
{/if}

{#if matrix}
  {#if rows.length === 0}
    <div class="card empty"><strong>No {view === 'groups' ? 'groups' : 'people'} yet</strong>Create some under {view === 'groups' ? 'Groups' : 'People'}, then come back to give them access.</div>
  {:else}
    <div class="card scroll">
      <table class="matrix">
        <thead>
          <tr><th>{view === 'groups' ? 'Group' : 'Person'}</th>{#each matrix.apps as a}<th>{a.name}</th>{/each}</tr>
        </thead>
        <tbody>
          {#each rows as r (r.id)}
            <tr>
              <th scope="row">
                {r.name}
                {#if view === 'groups'}<span class="faint"> · {r.members} member{r.members === 1 ? '' : 's'}</span>{/if}
                {#if r.status && r.status !== 'active'}<span class="badge bad">{r.status}</span>{/if}
              </th>
              {#each matrix.apps as a}
                {@const grants = r.grants[a.slug] ?? []}
                {@const eff = r.access?.[a.slug] ?? []}
                <td>
                  {#each grants as gr}
                    <button type="button" class="chip" class:deny={gr.effect === 'deny'} title={describeGrant(gr) || 'no conditions'}
                      onclick={() => { detail = { row: r, app: a.slug, grant: gr }; detailOpen = true; }}>
                      {gr.effect === 'deny' ? 'blocked' : gr.roles.join(', ')}{#if describeGrant(gr)}<span class="cond">●</span>{/if}
                    </button>
                  {/each}
                  {#if view === 'users' && grants.length === 0 && eff.length}
                    <button type="button" class="inherited" title="through a group or policy — click for why" onclick={() => openExplain(r.id, a.slug)}>{eff.join(', ')}</button>
                  {/if}
                  {#if grants.length === 0}
                    <button type="button" class="add" aria-label="Give {r.name} access to {a.name}" onclick={() => openGrant(r, a)}>+</button>
                  {/if}
                </td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <p class="faint legend">● has conditions or an expiry · grey = access through a group or policy</p>
  {/if}
{/if}

<Modal title="Give {g.row?.name ?? ''} access to {g.appName}" bind:open={grantOpen}>
  <label class="check"><input type="checkbox" bind:checked={g.deny} /> Block instead (wins over any other access)</label>
  {#if !g.deny}
    <div class="lbl">Role</div>
    {#each appRoles as role}
      <label class="check"><input type="checkbox" value={role.slug} bind:group={g.roles} /> <strong>{role.name}</strong> <span class="muted">{role.description}</span></label>
    {/each}
    <div class="lbl">Only from <span class="hint">(leave empty for anywhere)</span></div>
    <div class="row">
      {#each zones as z}<label class="check inline"><input type="checkbox" value={z.slug} bind:group={g.zones} /> {z.name}</label>{/each}
      {#if zones.length === 0}<span class="faint">No network zones defined yet.</span>{/if}
    </div>
    <label class="check"><input type="checkbox" bind:checked={g.mfa} /> Require two-step verification</label>
    <label for="days">Expires <span class="hint">(0 = never)</span></label>
    <div class="row"><input id="days" type="number" min="0" max="3650" bind:value={g.days} style="width:100px" /> days</div>
  {/if}

  <div class="preview">
    {#if previewErr}<div class="notice bad">{previewErr}</div>
    {:else if preview}
      <strong>{preview.gained} {preview.gained === 1 ? 'person gains' : 'people gain'} access, {preview.lost} lose{preview.lost === 1 ? 's' : ''} it</strong>
      {#if preview.changes?.length}
        <ul>{#each preview.changes.slice(0, 8) as c}<li>{c.username}: {c.before.join(', ') || 'no access'} → {c.after.join(', ') || 'no access'}</li>{/each}</ul>
      {/if}
    {:else}<span class="faint">Pick a role to see who would gain access.</span>{/if}
  </div>
  <div class="row actions"><span class="spacer"></span><button class="ghost" type="button" onclick={() => (grantOpen = false)}>Cancel</button>
    <button type="button" disabled={saving || (!g.deny && g.roles.length === 0)} onclick={saveGrant}>{g.deny ? 'Block' : 'Give access'}</button></div>
</Modal>

<Modal title="{detail?.row.name} · {detail?.app}" bind:open={detailOpen}>
  {#if detail}
    <dl class="kv">
      <dt>{detail.grant.effect === 'deny' ? 'Blocked' : 'Roles'}</dt><dd>{detail.grant.effect === 'deny' ? 'yes — overrides any other access' : detail.grant.roles.join(', ')}</dd>
      <dt>Conditions</dt><dd>{describeGrant(detail.grant) || 'none'}</dd>
    </dl>
    <div class="row actions"><span class="spacer"></span><button class="danger" type="button" onclick={removeGrant}>Remove this access</button></div>
  {/if}
</Modal>

<Modal title="Why can or can't someone use a service?" bind:open={explainOpen}>
  {#if matrix}
    <label for="exu">Person</label>
    <select id="exu" bind:value={ex.user} onchange={explain}><option value="">Choose…</option>{#each matrix.users as u}<option value={u.id}>{u.name}</option>{/each}</select>
    <label for="exa">Service</label>
    <select id="exa" bind:value={ex.app} onchange={explain}><option value="">Choose…</option>{#each matrix.apps as a}<option value={a.slug}>{a.name}</option>{/each}</select>
    <label for="exip">From IP address <span class="hint">(optional, to check network rules)</span></label>
    <input id="exip" placeholder="e.g. 192.168.1.20" bind:value={ex.ip} onchange={explain} />
    {#if explanation}<pre class="explain">{explanation}</pre>{/if}
  {/if}
</Modal>

<style>
  .scroll { overflow-x: auto; padding: 0; }
  .matrix th[scope='row'] { text-transform: none; letter-spacing: 0; font-size: 0.92rem; color: var(--fg); white-space: nowrap; }
  .matrix td { white-space: nowrap; }
  .chip { background: var(--accent-soft); color: var(--accent); border: 0; padding: 3px 10px; font-size: 0.85rem; border-radius: 99px; margin: 2px 4px 2px 0; }
  .chip.deny { background: var(--bad-soft); color: var(--bad); }
  .cond { margin-left: 5px; font-size: 0.6rem; vertical-align: middle; }
  .inherited { background: none; border: 0; color: var(--faint); font-weight: 500; padding: 3px 6px; font-size: 0.85rem; }
  .add { background: none; color: var(--faint); border: 1px dashed var(--line); width: 30px; height: 26px; padding: 0; justify-content: center; opacity: 0; }
  tr:hover .add, .add:focus-visible { opacity: 1; }
  .seg { display: inline-flex; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
  .seg button { border-radius: 0; background: var(--surface); color: var(--muted); border: 0; }
  .seg button.on { background: var(--accent-soft); color: var(--accent); }
  .legend { font-size: 0.82rem; margin-top: 8px; }
  label.check { display: flex; gap: 8px; align-items: baseline; font-weight: 500; margin: 8px 0; }
  label.check input { width: auto; }
  label.inline { margin-right: 12px; }
  .preview { margin-top: 18px; padding: 12px 14px; background: var(--surface-2); border-radius: 8px; font-size: 0.92rem; }
  .preview ul { margin: 8px 0 0; padding-left: 18px; }
  .actions { margin-top: 18px; }
  .explain { white-space: pre-wrap; background: var(--surface-2); padding: 12px; border-radius: 8px; margin-top: 16px; font-size: 0.88rem; }
</style>
