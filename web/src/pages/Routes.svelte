<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { app, saveCandidate, clone, fieldErr, uid, ask, readOnly } from '../lib/store.svelte'
  import type { FieldError, StaticRoute } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Toggle from '../components/Toggle.svelte'

  const routes = $derived(app.rs!.candidate.routes)
  let edit = $state<{ r: StaticRoute; index: number } | null>(null)
  let errs = $state<FieldError[]>([])
  const via = (gw: string) => {
    const c = app.rs!.candidate
    const inNet = (cidr: string) => { const [ip, b] = cidr.split('/'); const m = (s: string) => s.split('.').reduce((a, o) => a * 256 + +o, 0); const size = 2 ** (32 - +b); return Math.floor(m(ip) / size) === Math.floor(m(gw) / size) }
    return c.lans.find(l => inNet(l.address))?.name ?? (c.wireguard.enabled && inNet(c.wireguard.address) ? 'WireGuard' : '—')
  }
  function open(r: StaticRoute | null, index: number) {
    errs = []
    edit = { index, r: clone(r ?? { id: uid('rt'), enabled: true, destination: '', gateway: '', description: '' }) }
  }
  async function save() {
    if (!edit) return
    const r = clone(edit.r), i = edit.index
    errs = await saveCandidate(c => { if (i < 0) c.routes.push(r); else c.routes[i] = r })
    if (!errs.length) edit = null
  }
  async function remove(i: number) {
    if (!(await ask('Delete route', `Delete the route to ${routes[i].destination}?`, 'Delete'))) return
    await saveCandidate(c => { c.routes.splice(i, 1) })
  }
  async function toggle(i: number, v: boolean) { await saveCandidate(c => { c.routes[i].enabled = v }) }
  const e = (f: string) => edit ? fieldErr(errs, `routes[${edit.index < 0 ? routes.length : edit.index}].${f}`) : ''
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Static Routes</h1><p>Route specific subnets through another gateway on your network.</p></div>
    {#if !readOnly()}<div class="actions"><button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add route</button></div>{/if}
  </div>
  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th style="width:60px"></th><th>Destination network</th><th>Gateway</th><th>Interface</th><th>Description</th><th></th></tr></thead>
      <tbody>
        {#each routes as r, i}
          <tr class:off={!r.enabled}>
            <td><Toggle checked={r.enabled} ariaLabel={`Enable route ${r.destination}`} disabled={readOnly()} onchange={(v) => toggle(i, v)} /></td>
            <td class="mono">{r.destination}</td>
            <td class="mono">{r.gateway}</td>
            <td>{via(r.gateway)}</td>
            <td class="muted">{r.description}</td>
            <td class="actions">
              {#if !readOnly()}
                <button class="btn ghost icon" title="Edit" onclick={() => open(r, i)}><Icon name="edit" size={16} /></button>
                <button class="btn ghost icon" title="Delete" onclick={() => remove(i)}><Icon name="trash" size={16} /></button>
              {/if}
            </td>
          </tr>
        {:else}
          <tr><td colspan="6" class="empty">No static routes configured.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if edit}
  <Modal title={edit.index < 0 ? 'Add route' : 'Edit route'} onclose={() => (edit = null)}>
    <div class="stack">
      <div class="grid2">
        <div class="field"><label for="rd">Destination network</label><input id="rd" class="input mono" placeholder="10.50.0.0/16" bind:value={edit.r.destination} class:invalid={e('destination')} /><span class="err">{e('destination')}</span></div>
        <div class="field"><label for="rg">Gateway</label><input id="rg" class="input mono" placeholder="192.168.1.2" bind:value={edit.r.gateway} class:invalid={e('gateway')} /><span class="err">{e('gateway')}</span></div>
      </div>
      <div class="field"><label for="rn">Description</label><input id="rn" class="input" bind:value={edit.r.description} /></div>
      <p class="muted small">The gateway must be reachable on a directly connected LAN or WireGuard network.</p>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .small { font-size: 12.5px; margin: 0; }
</style>
