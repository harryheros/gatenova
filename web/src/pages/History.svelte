<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { app, restoreDraft, ask, readOnly, toast } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { HistoryEntry, Config } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'

  const secretKeys = new Set(['password', 'private_key', 'preshared_key', 'shared_secret', 'token', 'url', 'path'])
  let rows = $state<HistoryEntry[]>([])
  let loading = $state(true)
  let view = $state<{ id: number; cfg: Config } | null>(null)
  get<HistoryEntry[]>('/v1/history')
    .then(r => (rows = r))
    .catch(e => toast('err', (e as Error).message))
    .finally(() => (loading = false))

  async function restore(id: number) {
    if (readOnly()) return
    const version = app.latest!.draft_id
    if (!(await ask('Restore configuration', `Stage version #${id} as pending changes? Any unapplied edits will be replaced.`, 'Restore', false))) return
    try {
      await restoreDraft(`/v1/history/${id}/restore`, version)
      toast('info', `Version #${id} staged as pending changes. Review and apply.`)
    } catch (e) {
      toast('err', (e as Error).message)
    }
  }
  async function show(id: number) {
    try {
      view = { id, cfg: await get<Config>(`/v1/history/${id}`) }
    } catch (e) {
      toast('err', (e as Error).message)
    }
  }
  function maskSecrets(k: string, v: unknown) {
    return typeof v === 'string' && v !== '' && secretKeys.has(k) ? '••••••' : v
  }
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />Config History</h1><p>Saved snapshots of applied configurations. Restoring stages a previous version as pending changes.</p></div></div>
  <div class="card">
    {#if loading}
      <div class="empty">Loading history…</div>
    {:else}
      {#each rows as h, i}
        <div class="h">
          <div class="id">#{h.id}</div>
          <div class="grow">
            <div class="when">{new Date(h.time).toLocaleString()}{#if h.user}<span class="muted"> · {h.user}</span>{/if} {#if i === 0}<span class="badge green">Current</span>{/if}</div>
            <ul>{#each h.summary as c}<li>{c.text}</li>{/each}</ul>
          </div>
          <div class="row">
            <button class="btn ghost sm" onclick={() => show(h.id)}><Icon name="eye" size={15} />View</button>
            {#if i > 0 && !readOnly()}<button class="btn sm" onclick={() => restore(h.id)}><Icon name="history" size={15} />Restore</button>{/if}
          </div>
        </div>
      {:else}<div class="empty">No history yet.</div>{/each}
    {/if}
  </div>
</div>

{#if view}
  <Modal title={`Version #${view.id}`} onclose={() => (view = null)} wide>
    <pre class="out">{JSON.stringify(view.cfg, maskSecrets, 2)}</pre>
  </Modal>
{/if}

<style>
  .h { display: flex; gap: 16px; padding: 16px 22px; border-bottom: 1px solid var(--border); align-items: flex-start; }
  .h:last-child { border-bottom: 0; }
  .id { font-family: var(--mono); color: var(--dim); min-width: 44px; padding-top: 1px; }
  .when { font-weight: 600; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  ul { margin: 6px 0 0; padding-left: 18px; color: var(--muted); font-size: 13.5px; }
  @media (max-width: 640px) { .h { flex-wrap: wrap; gap: 10px; padding: 14px 16px; } }
</style>
