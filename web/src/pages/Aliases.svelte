<script lang="ts">
  import { onMount } from 'svelte'
  import { api, ApiError } from '../lib/api'
  import { labels } from '../lib/labels'
  import { clock } from '../lib/format'
  import { app, saveCandidate, clone, fieldErr, ask, toast, readOnly } from '../lib/store.svelte'
  import type { Alias, FieldError, ThreatFeeds, ThreatFeedStatus } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Modal from '../components/Modal.svelte'
  import Tabs from '../components/Tabs.svelte'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  let tab = $state('aliases')
  let edit = $state<{ a: Alias; index: number; origName: string; text: string } | null>(null)
  let errs = $state<FieldError[]>([])

  // Threat IP Feeds state
  const emptyFeeds = (): ThreatFeeds => ({ enabled: false, malware: true, scanners: false, custom_lists: [], allowed_ips: [] })
  let feeds = $state<ThreatFeeds>(emptyFeeds())
  let customText = $state('')
  let allowText = $state('')
  let feedErrs = $state<FieldError[]>([])
  let feedStatus = $state<ThreatFeedStatus | null>(null)
  let refreshing = $state(false)

  $effect(() => {
    const tf = c.firewall.threat_feeds ?? emptyFeeds()
    feeds = clone(tf)
    customText = (tf.custom_lists ?? []).join('\n')
    allowText = (tf.allowed_ips ?? []).join('\n')
  })

  async function loadFeedStatus() {
    try {
      feedStatus = await api<ThreatFeedStatus>('GET', '/v1/firewall/feeds')
    } catch { /* ignore */ }
  }
  onMount(loadFeedStatus)

  async function saveFeeds() {
    feedErrs = []
    const next: ThreatFeeds = {
      enabled: feeds.enabled,
      malware: feeds.malware,
      scanners: feeds.scanners,
      custom_lists: customText.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
      allowed_ips: allowText.split(/[\s,]+/).map(s => s.trim()).filter(Boolean),
    }
    feedErrs = await saveCandidate(cf => { cf.firewall.threat_feeds = next })
    if (!feedErrs.length) toast('ok', 'Threat IP feed settings saved')
  }

  async function refreshFeeds() {
    refreshing = true
    try {
      feedStatus = await api<ThreatFeedStatus>('POST', '/v1/firewall/feeds/refresh')
      toast('ok', `Threat feeds refreshed (${(feedStatus.ipv4 + feedStatus.ipv6).toLocaleString()} entries)`)
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'Failed to refresh threat feeds')
    } finally {
      refreshing = false
    }
  }

  const fe = (prefix: string) => fieldErr(feedErrs, prefix) || feedErrs.find(x => x.path.startsWith(prefix))?.message || ''

  function open(a: Alias | null, index: number) {
    errs = []
    const x: Alias = clone(a ?? { name: '', type: 'hosts' as const, values: [] as string[], description: '' })
    edit = { a: x, index, origName: x.name, text: x.values.join('\n') }
  }
  function usedBy(name: string) {
    const ref = 'alias:' + name
    return c.firewall.rules.filter(r => r.source === ref || r.destination === ref || r.dest_port === ref).length +
      c.port_forwards.filter(p => p.source === ref).length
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
    <div><h1>Aliases &amp; Threat Feeds</h1><p>Reusable address/port groups and automated IP threat intelligence blocklists.</p></div>
    {#if !readOnly() && tab === 'aliases'}
      <div class="actions"><button class="btn primary" onclick={() => open(null, -1)}><Icon name="plus" size={16} />Add alias</button></div>
    {/if}
  </div>

  <Tabs bind:active={tab} tabs={[
    { id: 'aliases', label: 'Aliases', count: c.firewall.aliases.length },
    { id: 'feeds', label: 'Threat IP Feeds' },
  ]} />

  {#if tab === 'aliases'}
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
  {:else}
    <div class="stack">
      <div class="feed-strip">
        <div class="fstat">
          <span class="flabel">Protection</span>
          <span class="fval">{#if feedStatus?.enabled}<span class="badge green">Active</span>{:else}<span class="badge">Off</span>{/if}</span>
        </div>
        <div class="fstat">
          <span class="flabel">Blocked ranges</span>
          <span class="fval mono">{feedStatus?.enabled ? (feedStatus.ipv4 + feedStatus.ipv6).toLocaleString() : '0'}</span>
          <span class="fsub">{feedStatus?.enabled ? `${feedStatus.ipv4.toLocaleString()} IPv4 · ${feedStatus.ipv6.toLocaleString()} IPv6` : 'Refreshes every 12 hours'}</span>
        </div>
        <div class="fstat">
          <span class="flabel">Blocked packets</span>
          <span class="fval mono">{feedStatus?.blocked?.toLocaleString() ?? '0'}</span>
          <span class="fsub">Inbound &amp; outbound matches</span>
        </div>
        <div class="fstat">
          <span class="flabel">Last sync</span>
          <span class="fval">{feedStatus?.updated ? clock(feedStatus.updated) : 'Not synced'}</span>
          {#if feedStatus?.error}<span class="fsub err">{feedStatus.error}</span>{:else}<span class="fsub">Private &amp; LAN ranges always protected</span>{/if}
        </div>
        {#if !readOnly() && app.rs?.running.firewall.threat_feeds?.enabled}
          <div class="faction">
            <button class="btn sm" onclick={refreshFeeds} disabled={refreshing}>
              <Icon name="refresh" size={14} />{refreshing ? 'Refreshing...' : 'Refresh now'}
            </button>
          </div>
        {/if}
      </div>

      <div class="card">
        <div class="card-body stack">
          <div class="row-between">
            <div>
              <b>Enable automated threat IP blocking</b>
              <div class="muted small">Drops inbound connections from and outbound connections to known-malicious external IP ranges before user rules run.</div>
            </div>
            <Toggle bind:checked={feeds.enabled} ariaLabel="Enable automated threat IP blocking" disabled={readOnly()} />
          </div>

          <div class="grid2">
            <label class="feed-card" class:disabled={!feeds.enabled}>
              <div class="row-between">
                <b>Malware &amp; Botnet Netblocks</b>
                <input type="checkbox" bind:checked={feeds.malware} disabled={readOnly() || !feeds.enabled} />
              </div>
              <span class="muted small">Spamhaus DROP — hijacked netblocks and active botnet command infrastructure. Low false-positive rate.</span>
            </label>
            <label class="feed-card" class:disabled={!feeds.enabled}>
              <div class="row-between">
                <b>Active Internet Scanners</b>
                <input type="checkbox" bind:checked={feeds.scanners} disabled={readOnly() || !feeds.enabled} />
              </div>
              <span class="muted small">CINS Army — external hosts observed probing ports, brute-forcing SSH, and scanning networks.</span>
            </label>
          </div>

          <div class="grid2">
            <div class="field">
              <label for="tf-custom">Custom HTTPS feed URLs (one per line)</label>
              <textarea id="tf-custom" class="input mono" rows="4" bind:value={customText} disabled={readOnly() || !feeds.enabled} class:invalid={fe('firewall.threat_feeds.custom_lists')} placeholder="https://feeds.example.com/blocklist.txt"></textarea>
              <span class="err">{fe('firewall.threat_feeds.custom_lists')}</span>
              <span class="hint">Plain-text lists of IP addresses or CIDR ranges over HTTPS (comments starting with # or ; are ignored).</span>
            </div>
            <div class="field">
              <label for="tf-allow">Allowlist overrides (IPs or CIDRs)</label>
              <textarea id="tf-allow" class="input mono" rows="4" bind:value={allowText} disabled={readOnly() || !feeds.enabled} class:invalid={fe('firewall.threat_feeds.allowed_ips')} placeholder="198.51.100.10&#10;203.0.113.0/24"></textarea>
              <span class="err">{fe('firewall.threat_feeds.allowed_ips')}</span>
              <span class="hint">Addresses listed here are never blocked by threat feeds, even if they appear in an upstream list.</span>
            </div>
          </div>

          {#if !readOnly()}
            <div class="actions"><button class="btn primary" onclick={saveFeeds}>Save threat feed settings</button></div>
          {/if}
        </div>
      </div>
    </div>
  {/if}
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
  .feed-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; align-items: center; }
  .fstat { display: flex; flex-direction: column; gap: 2px; }
  .flabel { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .fval { font-size: 18px; font-weight: 600; }
  .fsub { font-size: 12px; color: var(--muted); }
  .faction { display: flex; justify-content: flex-end; }
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .small { font-size: 12.5px; }
  .feed-card { display: flex; flex-direction: column; gap: 6px; padding: 14px; border: 1px solid var(--border); border-radius: 10px; background: var(--card-2); cursor: pointer; }
  .feed-card.disabled { opacity: .6; cursor: default; }
  .card-body { padding: 18px; }
</style>
