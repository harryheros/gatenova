<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { app, saveCandidate, clone, fieldErr, ask, toast, readOnly } from '../lib/store.svelte'
  import type { Alias, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'

  const c = $derived(app.rs!.candidate)
  let edit = $state<{ a: Alias; index: number; origName: string; text: string } | null>(null)
  let errs = $state<FieldError[]>([])

  function open(a: Alias | null, index: number) {
    errs = []
    const x: Alias = clone(a ?? { name: '', type: 'hosts' as const, values: [] as string[], description: '' })
    edit = { a: x, index, origName: x.name, text: x.values.join('\n') }
  }
  function usedBy(name: string) {
    const ref = 'alias:' + name
    return c.firewall.rules.filter(r => r.source === ref || r.destination === ref || r.dest_port === ref).length +
      c.port_forwards.filter(p => p.source === ref).length +
      (c.policy_routes ?? []).filter(r => r.source === ref || r.destination === ref || r.dest_port === ref).length
  }
  async function save() {
    if (!edit) return
    const a = clone(edit.a), idx = edit.index
    a.values = edit.text.split(/[\s,]+/).filter(Boolean)
    const oldName = idx >= 0 ? c.firewall.aliases[idx].name : ''
    errs = await saveCandidate(cf => {
      if (idx < 0) cf.firewall.aliases.push(a)
      else {
        cf.firewall.aliases[idx] = a
        if (oldName && oldName !== a.name) {
          const o = 'alias:' + oldName, n = 'alias:' + a.name
          for (const r of cf.firewall.rules) { if (r.source === o) r.source = n; if (r.destination === o) r.destination = n; if (r.dest_port === o) r.dest_port = n }
          for (const p of cf.port_forwards) if (p.source === o) p.source = n
          for (const pr of cf.policy_routes ?? []) { if (pr.source === o) pr.source = n; if (pr.destination === o) pr.destination = n; if (pr.dest_port === o) pr.dest_port = n }
        }
      }
    })
    if (!errs.length) edit = null
  }
  async function remove(i: number) {
    const a = c.firewall.aliases[i]
    const refs = usedBy(a.name)
    if (refs) { toast('err', `"${a.name}" is used by ${refs} ${refs === 1 ? 'reference' : 'references'}. Remove them first.`); return }
    if (!(await ask('Delete alias', `Delete alias "${a.name}"?`, 'Delete'))) return
    await saveCandidate(cf => { cf.firewall.aliases.splice(i, 1) })
  }
  const e = (f: string) => edit ? fieldErr(errs, `firewall.aliases[${edit.index < 0 ? c.firewall.aliases.length : edit.index}].${f}`) || errs.find(x => x.path.startsWith(`firewall.aliases[${edit!.index < 0 ? c.firewall.aliases.length : edit!.index}].${f}`))?.message || '' : ''
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Aliases</h1><p>Named groups of addresses or ports to use in rules, port forwards, and policy routes.</p></div>
    {#if !readOnly()}
      <div class="actions"><button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add alias</button></div>
    {/if}
  </div>

    <div class="card table-wrap">
      <table class="t tcards" use:labels>
        <thead><tr><th>Name</th><th>Type</th><th>Values</th><th>Description</th><th>Used by</th><th></th></tr></thead>
        <tbody>
          {#each c.firewall.aliases as a, i}
            {@const refs = usedBy(a.name)}
            <tr>
              <td class="mono"><b>{a.name}</b></td>
              <td><span class="badge {a.type === 'hosts' ? 'blue' : ''}">{a.type === 'hosts' ? 'Hosts' : 'Ports'}</span></td>
              <td><div class="vals">{#each a.values.slice(0, 6) as v}<span class="v mono">{v}</span>{/each}{#if a.values.length > 6}<span class="muted">+{a.values.length - 6}</span>{/if}</div></td>
              <td class="muted">{a.description || '—'}</td>
              <td>{refs} {refs === 1 ? 'reference' : 'references'}</td>
              <td class="actions">
                {#if !readOnly()}
                  <button class="btn ghost icon" title="Edit" onclick={() => open(a, i)}><Icon name="edit" size={16} /></button>
                  <button class="btn ghost icon" title="Delete" onclick={() => remove(i)}><Icon name="trash" size={16} /></button>
                {/if}
              </td>
            </tr>
          {:else}
            <tr><td colspan="6" class="empty">No aliases configured.</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
</div>

{#if edit}
  <Modal title={edit.index < 0 ? 'Add alias' : `Edit ${edit.origName}`} onclose={() => (edit = null)}>
    <div class="stack">
      <div class="grid2">
        <div class="field"><label for="n">Name</label><input id="n" class="input mono" bind:value={edit.a.name} placeholder="nas_hosts" class:invalid={e('name')} /><span class="err">{e('name')}</span></div>
        <div class="field"><span class="label">Type</span><div class="seg" role="radiogroup" aria-label="Alias type"><button type="button" role="radio" aria-checked={edit.a.type === 'hosts'} class:on={edit.a.type === 'hosts'} onclick={() => (edit!.a.type = 'hosts')}>Hosts</button><button type="button" role="radio" aria-checked={edit.a.type === 'ports'} class:on={edit.a.type === 'ports'} onclick={() => (edit!.a.type = 'ports')}>Ports</button></div></div>
      </div>
      <div class="field"><label for="v">{edit.a.type === 'hosts' ? 'Addresses or networks' : 'Ports or ranges'} (one per line)</label>
        <textarea id="v" class="input mono" rows="6" bind:value={edit.text} class:invalid={e('values')} placeholder={edit.a.type === 'hosts' ? '192.168.1.20\n10.0.0.0/8' : '80\n443\n8000-8100'}></textarea><span class="err">{e('values')}</span></div>
      <div class="field"><label for="d">Description</label><input id="d" class="input" bind:value={edit.a.description} /></div>
    </div>
    {#snippet footer()}
      <button class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button class="btn primary" onclick={save}>Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .vals { display: flex; flex-wrap: wrap; gap: 6px; }
  .v { background: var(--card-2); border: 1px solid var(--border); border-radius: 6px; padding: 1px 7px; }
</style>
