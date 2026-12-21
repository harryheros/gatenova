<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { onMount, untrack } from 'svelte'
  import { api, ApiError } from '../lib/api'
  import { clock } from '../lib/format'
  import { app, saveCandidate, clone, fieldErr, toast, readOnly } from '../lib/store.svelte'
  import type { FieldError, ThreatFeeds, ThreatFeedStatus } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  const emptyFeeds = (): ThreatFeeds => ({ enabled: false, malware: true, scanners: false, custom_lists: [], allowed_ips: [] })
  let feeds = $state<ThreatFeeds>(emptyFeeds())
  let customText = $state('')
  let allowText = $state('')
  let feedErrs = $state<FieldError[]>([])
  let feedStatus = $state<ThreatFeedStatus | null>(null)
  let refreshing = $state(false)

  // Reload only when candidate is replaced wholesale, not on 5s background polls.
  $effect(() => {
    app.rev
    untrack(() => {
      const tf = app.rs!.candidate.firewall.threat_feeds ?? emptyFeeds()
      feeds = clone(tf)
      customText = (tf.custom_lists ?? []).join('\n')
      allowText = (tf.allowed_ips ?? []).join('\n')
    })
  })

  async function loadFeedStatus() {
    try {
      feedStatus = await api<ThreatFeedStatus>('GET', '/v1/firewall/feeds')
    } catch { /* ignore */ }
  }
  onMount(() => {
    loadFeedStatus()
    const t = setInterval(() => { if (!document.hidden) loadFeedStatus() }, 15000)
    return () => clearInterval(t)
  })

  async function saveFeeds() {
    feedErrs = []
    const next: ThreatFeeds = {
      enabled: feeds.enabled,
      malware: feeds.malware,
      scanners: feeds.scanners,
      custom_lists: customText.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
      allowed_ips: allowText.split(/[\s,]+/).map(s => s.trim()).filter(Boolean),
    }
    feedErrs = await saveCandidate(cf => { cf.firewall.threat_feeds = next }, 'Saved. Apply changes to use the new settings.')
  }

  async function refreshFeeds() {
    refreshing = true
    try {
      feedStatus = await api<ThreatFeedStatus>('POST', '/v1/firewall/feeds/refresh')
      toast('ok', `Threat feeds updated (${(feedStatus.ipv4 + feedStatus.ipv6).toLocaleString()} entries)`)
    } catch (err) {
      toast('err', err instanceof ApiError ? err.message : 'The threat feeds could not be updated')
    } finally {
      refreshing = false
    }
  }

  const fe = (prefix: string) => fieldErr(feedErrs, prefix) || feedErrs.find(x => x.path.startsWith(prefix))?.message || ''
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Threat Feeds</h1><p>Blocks traffic to and from addresses on public threat lists, before your rules.</p></div>
    {#if !readOnly() && app.rs?.running.firewall.threat_feeds?.enabled}
      <div class="actions">
        <button class="btn" onclick={refreshFeeds} disabled={refreshing}><Icon name="refresh" size={15} />{refreshing ? 'Updating…' : 'Update now'}</button>
      </div>
    {/if}
  </div>

  {#if feedStatus?.enabled}
    <div class="card kpi-strip cols3">
      <div class="kpi">
        <span class="kk">Listed ranges</span>
        <span class="kv mono">{(feedStatus.ipv4 + feedStatus.ipv6).toLocaleString()}</span>
        <span class="ks">{feedStatus.ipv4.toLocaleString()} IPv4 · {feedStatus.ipv6.toLocaleString()} IPv6</span>
      </div>
      <div class="kpi">
        <span class="kk">Blocked packets</span>
        <span class="kv mono">{feedStatus.blocked?.toLocaleString() ?? '0'}</span>
      </div>
      <div class="kpi">
        <span class="kk">Last update</span>
        <span class="kv">{feedStatus.updated ? clock(feedStatus.updated) : '—'}</span>
        {#if feedStatus.error}<span class="ks bad" title={feedStatus.error}>{feedStatus.error}</span>{:else}<span class="ks">Updated every 12 hours</span>{/if}
      </div>
    </div>
  {/if}

  <div class="card">
    <div class="card-pad stack">
      <div class="row-between">
        <div>
          <b>Threat feeds</b>
          <div class="muted small">Private, loopback and multicast ranges are never taken from a list.</div>
        </div>
        <Toggle bind:checked={feeds.enabled} ariaLabel="Threat feeds" disabled={readOnly()} />
      </div>

      <div class="grid2">
        <label class="feed-card" class:disabled={!feeds.enabled}>
          <div class="row-between">
            <b>Malware and botnets</b>
            <input type="checkbox" bind:checked={feeds.malware} disabled={readOnly() || !feeds.enabled} />
          </div>
          <span class="muted small">Spamhaus DROP: hijacked netblocks and botnet control servers.</span>
        </label>
        <label class="feed-card" class:disabled={!feeds.enabled}>
          <div class="row-between">
            <b>Internet scanners</b>
            <input type="checkbox" bind:checked={feeds.scanners} disabled={readOnly() || !feeds.enabled} />
          </div>
          <span class="muted small">CINS Army: hosts seen probing ports and guessing passwords.</span>
        </label>
      </div>

      <div class="grid2">
        <div class="field">
          <label for="tf-custom">Custom lists</label>
          <textarea id="tf-custom" class="input mono" rows="4" bind:value={customText} disabled={readOnly() || !feeds.enabled} class:invalid={fe('firewall.threat_feeds.custom_lists')} placeholder="https://feeds.example.com/blocklist.txt"></textarea>
          <span class="err">{fe('firewall.threat_feeds.custom_lists')}</span>
          <span class="hint">One HTTPS address per line, each a plain-text list of addresses and CIDR ranges.</span>
        </div>
        <div class="field">
          <label for="tf-allow">Never block</label>
          <textarea id="tf-allow" class="input mono" rows="4" bind:value={allowText} disabled={readOnly() || !feeds.enabled} class:invalid={fe('firewall.threat_feeds.allowed_ips')} placeholder="198.51.100.10&#10;203.0.113.0/24"></textarea>
          <span class="err">{fe('firewall.threat_feeds.allowed_ips')}</span>
          <span class="hint">Addresses and CIDR ranges that stay reachable even when a list includes them.</span>
        </div>
      </div>

      {#if !readOnly()}
        <div class="form-actions"><button class="btn primary" onclick={saveFeeds}>Save</button></div>
      {/if}
    </div>
  </div>
</div>

<style>
  .row-between { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .small { font-size: 12.5px; }
  .feed-card { display: flex; flex-direction: column; gap: 6px; padding: 14px 16px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--card-2); cursor: pointer; }
  .feed-card.disabled { opacity: .6; cursor: default; }
</style>
