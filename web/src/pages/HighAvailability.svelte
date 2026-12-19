<script lang="ts">
  import { onMount } from 'svelte'
  import { api, ApiError } from '../lib/api'
  import { clock } from '../lib/format'
  import { app, saveCandidate, clone, fieldErr, ask, toast, readOnly } from '../lib/store.svelte'
  import type { FieldError, HAConfig, HAStatus } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  const runningHA = $derived(app.rs!.running.ha)
  const vipTargets = $derived([
    ...c.lans.map(l => ({ id: l.id, label: `${l.name} (${l.address})` })),
    ...c.wans.filter(w => w.enabled && w.type === 'static' && w.static).map(w => ({ id: w.id, label: `${w.name} (${w.static!.address})` })),
  ])

  const defaultHA = (): HAConfig => ({
    enabled: false,
    role: 'primary',
    virtual_router_id: 51,
    priority: 120,
    preempt: false,
    sync_interface: c.lans[0]?.id ?? 'lan',
    peer_address: '',
    sync_port: 9443,
    shared_secret: '',
    virtual_ips: [],
  })

  let form = $state<HAConfig>(defaultHA())
  let errs = $state<FieldError[]>([])
  let status = $state<HAStatus | null>(null)
  let showSecret = $state(false)
  let syncing = $state(false)
  let failingOver = $state(false)

  $effect(() => {
    form = clone(c.ha ?? defaultHA())
    if (!form.sync_interface && c.lans[0]) form.sync_interface = c.lans[0].id
  })

  async function loadStatus() {
    try {
      status = await api<HAStatus>('GET', '/v1/ha/status')
    } catch { /* ignore */ }
  }

  onMount(() => {
    loadStatus()
    const t = setInterval(() => { if (!document.hidden) loadStatus() }, 5000)
    return () => clearInterval(t)
  })

  function generateSecret() {
    const bytes = new Uint8Array(24)
    crypto.getRandomValues(bytes)
    form.shared_secret = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
    showSecret = true
  }

  function setRole(role: 'primary' | 'standby') {
    form.role = role
    if (role === 'primary' && form.priority <= 100) form.priority = 120
    if (role === 'standby' && form.priority >= 100) form.priority = 80
  }

  function addVIP() {
    form.virtual_ips = [...form.virtual_ips, { interface: vipTargets[0]?.id ?? 'lan', address: '' }]
  }

  function removeVIP(i: number) {
    form.virtual_ips = form.virtual_ips.filter((_, idx) => idx !== i)
  }

  async function save() {
    errs = []
    const next = clone(form)
    next.virtual_router_id = Number(next.virtual_router_id) || 51
    next.priority = Number(next.priority) || (next.role === 'standby' ? 80 : 120)
    next.sync_port = Number(next.sync_port) || 9443
    errs = await saveCandidate(cf => { cf.ha = next })
    if (!errs.length) toast('ok', 'High Availability settings saved')
  }

  async function syncNow() {
    syncing = true
    try {
      status = await api<HAStatus>('POST', '/v1/ha/sync')
      toast('ok', 'Configuration synchronized to standby node')
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'Configuration sync failed')
    } finally {
      syncing = false
    }
  }

  async function triggerFailover() {
    if (!(await ask('Trigger failover', 'Step down this node so the peer assumes MASTER ownership of all virtual IPs? Active sessions may briefly reconnect.', 'Trigger failover'))) return
    failingOver = true
    try {
      status = await api<HAStatus>('POST', '/v1/ha/failover')
      toast('ok', 'Failover initiated')
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'Failover failed')
    } finally {
      failingOver = false
    }
  }

  const e = (path: string) => fieldErr(errs, path) || ''
  function stateBadge(s?: string) {
    if (s === 'master') return 'green'
    if (s === 'backup') return 'blue'
    if (s === 'fault') return 'red'
    return ''
  }
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>High Availability</h1>
      <p>Active/Standby VRRP failover with floating virtual IPs and AES-256-GCM encrypted live configuration sync.</p>
    </div>
    {#if !readOnly() && runningHA?.enabled}
      <div class="actions">
        {#if runningHA.role === 'primary'}
          <button class="btn" onclick={syncNow} disabled={syncing}>
            <Icon name="refresh" size={15} />{syncing ? 'Syncing...' : 'Sync to standby'}
          </button>
        {/if}
        <button class="btn" onclick={triggerFailover} disabled={failingOver}>
          {failingOver ? 'Failing over...' : 'Trigger failover'}
        </button>
      </div>
    {/if}
  </div>

  <div class="ha-strip">
    <div class="hstat">
      <span class="hlabel">Local Node State</span>
      <span class="hval">
        {#if status?.enabled}
          <span class="badge {stateBadge(status.vrrp_state)}">{(status.vrrp_state || 'unknown').toUpperCase()}</span>
        {:else}
          <span class="badge">Standalone</span>
        {/if}
      </span>
      <span class="hsub">{status?.enabled ? `Role: ${status.role} · VRID ${status.virtual_router_id} · Priority ${status.priority}` : 'Enable HA to form a 2-node cluster'}</span>
    </div>
    <div class="hstat">
      <span class="hlabel">Peer Node</span>
      <span class="hval">
        {#if !status?.enabled}
          —
        {:else if status.peer_reachable}
          <span class="badge green">Online</span>
        {:else}
          <span class="badge red">Unreachable</span>
        {/if}
      </span>
      <span class="hsub">
        {#if status?.enabled}
          {status.peer_hostname ? `${status.peer_hostname} (${status.peer_address})` : status.peer_address}
          {#if status.peer_state} · {status.peer_state.toUpperCase()}{/if}
        {:else}
          No peer configured
        {/if}
      </span>
    </div>
    <div class="hstat">
      <span class="hlabel">Config Sync</span>
      <span class="hval">
        {#if !status?.enabled}
          —
        {:else if status.in_sync}
          <span class="badge green">In Sync</span>
        {:else}
          <span class="badge amber">Out of Sync</span>
        {/if}
      </span>
      <span class="hsub">
        {#if status?.last_error}
          <span class="err">{status.last_error}</span>
        {:else if status?.last_sync}
          Last sync {clock(status.last_sync)}
        {:else}
          Encrypted sync on apply &amp; heartbeat
        {/if}
      </span>
    </div>
    <div class="hstat">
      <span class="hlabel">Virtual IPs</span>
      <span class="hval mono">{status?.enabled ? status.virtual_ips.length : form.virtual_ips.length}</span>
      <span class="hsub">Floating gateway addresses</span>
    </div>
  </div>

  <div class="card">
    <div class="card-body stack">
      <div class="row-between">
        <div>
          <b>Enable High Availability cluster</b>
          <div class="muted small">Pairs two GateNova appliances using unicast VRRP heartbeats and automatic encrypted config replication.</div>
        </div>
        <Toggle bind:checked={form.enabled} ariaLabel="Enable High Availability cluster" disabled={readOnly()} />
      </div>

      <div class="grid2">
        <div class="field">
          <span class="label">Node role</span>
          <div class="seg" role="radiogroup" aria-label="Cluster role">
            <button type="button" role="radio" aria-checked={form.role === 'primary'} class:on={form.role === 'primary'} disabled={readOnly() || !form.enabled} onclick={() => setRole('primary')}>Primary (Active)</button>
            <button type="button" role="radio" aria-checked={form.role === 'standby'} class:on={form.role === 'standby'} disabled={readOnly() || !form.enabled} onclick={() => setRole('standby')}>Standby (Backup)</button>
          </div>
          <span class="hint">{form.role === 'primary' ? 'Pushes confirmed configuration changes to the standby node automatically.' : 'Receives encrypted configuration updates from the primary while preserving local host IPs.'}</span>
        </div>

        <div class="field">
          <label for="ha-sync-if">Heartbeat &amp; sync network</label>
          <select id="ha-sync-if" class="input" bind:value={form.sync_interface} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.sync_interface'))}>
            {#each c.lans as l}<option value={l.id}>{l.name} ({l.address})</option>{/each}
          </select>
          <span class="err">{e('ha.sync_interface')}</span>
        </div>
      </div>

      <div class="grid3">
        <div class="field">
          <label for="ha-peer">Peer node IPv4 address</label>
          <input id="ha-peer" class="input mono" bind:value={form.peer_address} placeholder="192.168.1.2" disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.peer_address'))} />
          <span class="err">{e('ha.peer_address')}</span>
        </div>
        <div class="field">
          <label for="ha-vrid">Virtual Router ID (1–255)</label>
          <input id="ha-vrid" type="number" min="1" max="255" class="input mono" bind:value={form.virtual_router_id} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.virtual_router_id'))} />
          <span class="err">{e('ha.virtual_router_id')}</span>
        </div>
        <div class="field">
          <label for="ha-prio">VRRP Priority (1–254)</label>
          <input id="ha-prio" type="number" min="1" max="254" class="input mono" bind:value={form.priority} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.priority'))} />
          <span class="err">{e('ha.priority')}</span>
        </div>
      </div>

      <div class="grid2">
        <div class="field">
          <label for="ha-secret">Cluster shared secret</label>
          <div class="secret-row">
            <input id="ha-secret" type={showSecret ? 'text' : 'password'} class="input mono" bind:value={form.shared_secret} placeholder="Minimum 16 characters — must match on both nodes" disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.shared_secret'))} />
            <button type="button" class="btn sm" disabled={readOnly() || !form.enabled} onclick={() => (showSecret = !showSecret)}>{showSecret ? 'Hide' : 'Show'}</button>
            {#if !readOnly()}
              <button type="button" class="btn sm" disabled={!form.enabled} onclick={generateSecret}>Generate</button>
            {/if}
          </div>
          <span class="err">{e('ha.shared_secret')}</span>
          <span class="hint">Used for both VRRP authentication and AES-256-GCM encryption of live config sync.</span>
        </div>

        <div class="grid2">
          <div class="field">
            <label for="ha-port">Encrypted sync TCP port</label>
            <input id="ha-port" type="number" min="1024" max="65535" class="input mono" bind:value={form.sync_port} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.sync_port'))} />
            <span class="err">{e('ha.sync_port')}</span>
          </div>
          <div class="field">
            <span class="label">Preempt on recovery</span>
            <div style="padding-top:6px"><Toggle bind:checked={form.preempt} ariaLabel="Preempt on recovery" disabled={readOnly() || !form.enabled} /></div>
            <span class="hint">Off avoids unnecessary failback flap when the primary reboots.</span>
          </div>
        </div>
      </div>

      <div class="vip-section">
        <div class="row-between">
          <div>
            <b>Floating Virtual IPs (VRRP)</b>
            <div class="muted small">Assign one virtual gateway IP per LAN or static WAN. Clients should use the LAN virtual IP as their default gateway.</div>
          </div>
          {#if !readOnly()}
            <button type="button" class="btn sm" disabled={!form.enabled || !vipTargets.length} onclick={addVIP}><Icon name="plus" size={14} />Add virtual IP</button>
          {/if}
        </div>
        {#if e('ha.virtual_ips')}<span class="err">{e('ha.virtual_ips')}</span>{/if}

        {#if form.virtual_ips.length}
          <div class="vip-list">
            {#each form.virtual_ips as vip, i}
              <div class="vip-row">
                <div class="field">
                  <select class="input" bind:value={vip.interface} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e(`ha.virtual_ips[${i}].interface`))}>
                    {#each vipTargets as t}<option value={t.id}>{t.label}</option>{/each}
                  </select>
                  <span class="err">{e(`ha.virtual_ips[${i}].interface`)}</span>
                </div>
                <div class="field">
                  <input class="input mono" bind:value={vip.address} placeholder="192.168.1.254/24" disabled={readOnly() || !form.enabled} class:invalid={Boolean(e(`ha.virtual_ips[${i}].address`))} />
                  <span class="err">{e(`ha.virtual_ips[${i}].address`)}</span>
                </div>
                {#if !readOnly()}
                  <button type="button" class="btn ghost icon" title="Remove" disabled={!form.enabled} onclick={() => removeVIP(i)}><Icon name="trash" size={16} /></button>
                {/if}
              </div>
            {/each}
          </div>
        {:else}
          <div class="muted small">No virtual IPs added yet.</div>
        {/if}
      </div>

      {#if !readOnly()}
        <div class="actions">
          <button class="btn primary" onclick={save}>Save High Availability settings</button>
        </div>
      {/if}
    </div>
  </div>
</div>

<style>
  .ha-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; margin-bottom: 16px; }
  .hstat { display: flex; flex-direction: column; gap: 3px; }
  .hlabel { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .hval { font-size: 18px; font-weight: 600; }
  .hsub { font-size: 12px; color: var(--muted); }
  .card-body { padding: 18px; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .small { font-size: 12.5px; }
  .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; }
  .secret-row { display: flex; gap: 8px; }
  .secret-row .input { flex: 1; }
  .vip-section { display: flex; flex-direction: column; gap: 10px; border-top: 1px solid var(--border); padding-top: 14px; }
  .vip-list { display: flex; flex-direction: column; gap: 8px; }
  .vip-row { display: grid; grid-template-columns: 1fr 1fr auto; gap: 10px; align-items: start; }
  @media (max-width: 720px) { .vip-row { grid-template-columns: 1fr; } }
</style>
