<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { onMount, untrack } from 'svelte'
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
  let busy = $state(false)

  // Reload only when candidate is replaced wholesale (discard/revert/restore),
  // never on background 5s status polls while editing.
  $effect(() => {
    app.rev
    untrack(() => {
      form = clone(app.rs!.candidate.ha ?? defaultHA())
      errs = []
      if (!form.sync_interface && app.rs!.candidate.lans[0]) form.sync_interface = app.rs!.candidate.lans[0].id
    })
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
    errs = await saveCandidate(cf => { cf.ha = next }, 'Saved. Apply changes to use the new settings.')
  }

  async function syncNow() {
    syncing = true
    try {
      status = await api<HAStatus>('POST', '/v1/ha/sync')
      toast('ok', 'Settings sent to the standby node')
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'Settings sync failed')
    } finally {
      syncing = false
    }
  }

  async function handOver() {
    if (!(await ask('Hand over to peer', 'Stop VRRP on this node so the peer takes over the virtual IPs? This node stays paused until you resume it, and connections through it are dropped.', 'Hand over', true))) return
    busy = true
    try {
      status = await api<HAStatus>('POST', '/v1/ha/failover')
      toast('ok', 'The peer node holds the virtual IPs; this node is paused')
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'Hand-over failed')
    } finally {
      busy = false
    }
  }

  async function resume() {
    busy = true
    try {
      status = await api<HAStatus>('POST', '/v1/ha/resume')
      toast('ok', 'VRRP resumed on this node')
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'Resume failed')
    } finally {
      busy = false
    }
  }

  const e = (path: string) => fieldErr(errs, path) || ''
  function stateBadge(s?: string) {
    if (s === 'master') return 'green'
    if (s === 'backup') return 'blue'
    if (s === 'fault') return 'red'
    if (s === 'maintenance') return 'amber'
    return ''
  }
  const stateName = (s?: string) => (s === 'maintenance' ? 'PAUSED' : (s || 'unknown').toUpperCase())
  const roleName = (r?: string) => (r === 'standby' ? 'Standby' : 'Primary')
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1><PageMark />High Availability</h1>
      <p>Two nodes share virtual IPs. When the MASTER fails, the other node takes them over.</p>
    </div>
    {#if !readOnly() && runningHA?.enabled}
      <div class="actions">
        {#if runningHA.role === 'primary'}
          <button class="btn" onclick={syncNow} disabled={syncing}>
            <Icon name="refresh" size={15} />{syncing ? 'Syncing…' : 'Sync now'}
          </button>
        {/if}
        {#if status?.maintenance}
          <button class="btn primary" onclick={resume} disabled={busy}>{busy ? 'Resuming…' : 'Resume'}</button>
        {:else if status?.vrrp_state === 'master'}
          <button class="btn" onclick={handOver} disabled={busy || !status.peer_reachable} title={status.peer_reachable ? '' : 'The peer node is not reachable'}>{busy ? 'Handing over…' : 'Hand over to peer'}</button>
        {/if}
      </div>
    {/if}
  </div>

  {#if status?.enabled}
    <div class="card kpi-strip">
      <div class="kpi">
        <span class="kk">This node</span>
        <span class="kv"><span class="badge {stateBadge(status.vrrp_state)}">{stateName(status.vrrp_state)}</span></span>
        <span class="ks">{roleName(status.role)} · priority {status.priority}</span>
      </div>
      <div class="kpi">
        <span class="kk">Peer</span>
        <span class="kv">{#if status.peer_reachable}<span class="badge green">Online</span>{:else}<span class="badge red">Unreachable</span>{/if}</span>
        <span class="ks">{status.peer_hostname ? `${status.peer_hostname} · ${status.peer_address}` : status.peer_address}{#if status.peer_state} · {stateName(status.peer_state)}{/if}</span>
      </div>
      <div class="kpi">
        <span class="kk">Settings sync</span>
        <span class="kv">{#if status.sync_paused}<span class="badge amber">Sync paused</span>{:else if status.in_sync}<span class="badge green">In sync</span>{:else}<span class="badge amber">Out of sync</span>{/if}</span>
        <span class="ks" title={status.last_error ?? ''}>{#if status.last_error}<span class="bad">{status.last_error}</span>{:else if status.last_sync}Last sync {clock(status.last_sync)}{:else}Not synced yet{/if}</span>
      </div>
      <div class="kpi">
        <span class="kk">Virtual IPs</span>
        <span class="kv mono">{status.virtual_ips.length}</span>
        <span class="ks mono">{status.virtual_ips.map(v => v.address.split('/')[0]).join(', ')}</span>
      </div>
    </div>
  {/if}

  <div class="card">
    <div class="card-pad stack">
      <div class="row-between">
        <div>
          <b>High Availability</b>
          <div class="muted small">Enable it on both nodes with the same shared secret.</div>
        </div>
        <Toggle bind:checked={form.enabled} ariaLabel="High Availability" disabled={readOnly()} />
      </div>

      <div class="grid2">
        <div class="field">
          <span class="label">Role</span>
          <div class="seg" role="radiogroup" aria-label="Role">
            <button type="button" role="radio" aria-checked={form.role === 'primary'} class:on={form.role === 'primary'} disabled={readOnly() || !form.enabled} onclick={() => setRole('primary')}>Primary</button>
            <button type="button" role="radio" aria-checked={form.role === 'standby'} class:on={form.role === 'standby'} disabled={readOnly() || !form.enabled} onclick={() => setRole('standby')}>Standby</button>
          </div>
          <span class="err">{e('ha.role')}</span>
          <span class="hint">{form.role === 'primary' ? 'Sends its settings to the standby after every applied change.' : 'Takes its settings from the primary and keeps its own name and addresses.'}</span>
        </div>

        <div class="field">
          <label for="ha-sync-if">Sync network</label>
          <select id="ha-sync-if" class="input" bind:value={form.sync_interface} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.sync_interface'))}>
            {#each c.lans as l}<option value={l.id}>{l.name} ({l.address})</option>{/each}
          </select>
          <span class="err">{e('ha.sync_interface')}</span>
        </div>
      </div>

      <div class="grid3">
        <div class="field">
          <label for="ha-peer">Peer address</label>
          <input id="ha-peer" class="input mono" bind:value={form.peer_address} placeholder="192.168.1.2" disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.peer_address'))} />
          <span class="err">{e('ha.peer_address')}</span>
        </div>
        <div class="field">
          <label for="ha-vrid">Virtual router ID</label>
          <input id="ha-vrid" type="number" min="1" max="255" class="input mono" bind:value={form.virtual_router_id} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.virtual_router_id'))} />
          <span class="err">{e('ha.virtual_router_id')}</span>
        </div>
        <div class="field">
          <label for="ha-prio">Priority</label>
          <input id="ha-prio" type="number" min="1" max="254" class="input mono" bind:value={form.priority} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.priority'))} />
          <span class="err">{e('ha.priority')}</span>
        </div>
      </div>

      <div class="grid2">
        <div class="field">
          <label for="ha-secret">Shared secret</label>
          <div class="secret-row">
            <input id="ha-secret" type={showSecret ? 'text' : 'password'} class="input mono" bind:value={form.shared_secret} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.shared_secret'))} autocomplete="off" />
            <button type="button" class="btn sm" disabled={readOnly() || !form.enabled} onclick={() => (showSecret = !showSecret)}>{showSecret ? 'Hide' : 'Show'}</button>
            {#if !readOnly()}
              <button type="button" class="btn sm" disabled={!form.enabled} onclick={generateSecret}>Generate</button>
            {/if}
          </div>
          <span class="err">{e('ha.shared_secret')}</span>
          <span class="hint">Encrypts the settings sync. Generate one here and enter the same on the other node.</span>
        </div>

        <div class="grid2">
          <div class="field">
            <label for="ha-port">Sync port</label>
            <input id="ha-port" type="number" min="1024" max="65535" class="input mono" bind:value={form.sync_port} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e('ha.sync_port'))} />
            <span class="err">{e('ha.sync_port')}</span>
          </div>
          <div class="field">
            <span class="label">Preempt</span>
            <div class="tg"><Toggle bind:checked={form.preempt} ariaLabel="Preempt" disabled={readOnly() || !form.enabled} /></div>
            <span class="hint">Take the virtual IPs back on return when this node has the higher priority.</span>
          </div>
        </div>
      </div>

      <div class="vip-section">
        <div class="row-between">
          <div>
            <b>Virtual IPs</b>
            <div class="muted small">DHCP hands out a LAN's virtual IP as gateway and DNS server, and only the MASTER serves DHCP.</div>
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
                  <select class="input" aria-label="Interface" bind:value={vip.interface} disabled={readOnly() || !form.enabled} class:invalid={Boolean(e(`ha.virtual_ips[${i}].interface`))}>
                    {#each vipTargets as t}<option value={t.id}>{t.label}</option>{/each}
                  </select>
                  <span class="err">{e(`ha.virtual_ips[${i}].interface`)}</span>
                </div>
                <div class="field">
                  <input class="input mono" aria-label="Virtual IP" bind:value={vip.address} placeholder="192.168.1.254/24" disabled={readOnly() || !form.enabled} class:invalid={Boolean(e(`ha.virtual_ips[${i}].address`))} />
                  <span class="err">{e(`ha.virtual_ips[${i}].address`)}</span>
                </div>
                {#if !readOnly()}
                  <button type="button" class="btn ghost icon" title="Remove" aria-label="Remove virtual IP" disabled={!form.enabled} onclick={() => removeVIP(i)}><Icon name="trash" size={16} /></button>
                {/if}
              </div>
            {/each}
          </div>
        {:else}
          <div class="muted small">No virtual IPs.</div>
        {/if}
      </div>

      {#if !readOnly()}
        <div class="form-actions">
          <button class="btn primary" onclick={save}>Save</button>
        </div>
      {/if}
    </div>
  </div>
</div>

<style>
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .small { font-size: 12.5px; }
  .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; }
  .secret-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .secret-row .input { flex: 1 1 180px; }
  .tg { padding-top: 7px; }
  .vip-section { display: flex; flex-direction: column; gap: 10px; border-top: 1px solid var(--border); padding-top: 16px; }
  .vip-list { display: flex; flex-direction: column; gap: 8px; }
  .vip-row { display: grid; grid-template-columns: 1fr 1fr auto; gap: 10px; align-items: start; }
  @media (max-width: 720px) { .vip-row { grid-template-columns: 1fr; } }
</style>
