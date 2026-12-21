<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, uid, readOnly, toast } from '../lib/store.svelte'
  import { post } from '../lib/api'
  import type { FieldError, Webhook, TestResult } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  let n = $state(clone(app.rs!.candidate.notify))
  let sl = $state(clone(app.rs!.candidate.syslog))
  let to = $state(app.rs!.candidate.notify.email.to.join(', '))
  $effect(() => { app.rev; untrack(() => { const c = app.rs!.candidate; n = clone(c.notify); sl = clone(c.syslog); to = c.notify.email.to.join(', ') }) })
  let errs = $state<FieldError[]>([])
  let results = $state<TestResult[] | null>(null)
  let testing = $state(false)

  const formats: { id: Webhook['format']; label: string; hint: string }[] = [
    { id: 'ntfy', label: 'ntfy', hint: 'A topic URL such as https://ntfy.sh/your-secret-topic, or your own ntfy server. The ntfy app displays it as a phone notification.' },
    { id: 'discord', label: 'Discord', hint: 'The channel webhook URL (Channel settings › Integrations › Webhooks).' },
    { id: 'slack', label: 'Slack', hint: 'An incoming webhook URL from your Slack app.' },
    { id: 'json', label: 'JSON', hint: 'Any service that accepts a JSON POST, such as Home Assistant or n8n. Fields: event, title, message, time, router.' },
  ]
  const events: { key: keyof typeof n.events; label: string; hint: string }[] = [
    { key: 'wan_down', label: 'WAN link down', hint: 'Only outages longer than the threshold below. If all WAN links drop, the alert is sent when connectivity returns.' },
    { key: 'login_failures', label: 'Repeated failed sign-ins', hint: 'Five failed attempts from one address within 10 minutes.' },
    { key: 'new_device', label: 'New device joins', hint: 'Only devices GateNova has never seen before.' },
    { key: 'config_change', label: 'Settings changed', hint: 'Lists the changes that were applied.' },
  ]
  function addHook() { n.webhooks.push({ id: uid('wh'), name: 'Phone', enabled: true, format: 'ntfy', url: '' }) }
  function form() {
    const f = clone(n)
    f.email.to = to.split(/[\s,;]+/).filter(Boolean)
    f.email.port = Number(f.email.port) || 0
    f.min_outage_minutes = Number(f.min_outage_minutes) || 0
    return f
  }
  async function save() {
    const f = form(), s = clone(sl)
    s.port = Number(s.port) || 0
    errs = await saveCandidate(c => { c.notify = f; c.syslog = s })
  }
  async function test() {
    testing = true; results = null
    try { results = await post<TestResult[]>('/v1/notify/test', form()) }
    catch (err) { toast('err', (err as Error).message) }
    finally { testing = false }
  }
  const e = (p: string) => fieldErr(errs, p)
  const anyChannel = $derived(n.email.enabled || n.webhooks.some(w => w.enabled))
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Notifications</h1><p>Alert delivery and remote syslog forwarding.</p></div>
  </div>
  <div class="stack">
    {#if !anyChannel}<div class="callout"><Icon name="info" /><div>No alerts are sent until you enable email or add a webhook below.</div></div>{/if}

    <section class="card card-pad stack">
      <div class="section-title">Email</div>
      <Toggle bind:checked={n.email.enabled} label="Send email" disabled={readOnly()} />
      {#if n.email.enabled}
        <div class="grid3">
          <div class="field"><label for="es">Mail server</label><input id="es" class="input mono" placeholder="smtp.example.com" bind:value={n.email.server} disabled={readOnly()} class:invalid={e('notify.email.server')} /><span class="err">{e('notify.email.server')}</span></div>
          <div class="field"><label for="ep">Port</label><input id="ep" class="input mono" type="number" bind:value={n.email.port} disabled={readOnly()} class:invalid={e('notify.email.port')} /><span class="err">{e('notify.email.port')}</span></div>
          <div class="field"><span class="label">Encryption</span>
            <div class="seg" role="radiogroup" aria-label="Encryption">
              {#each [['starttls', 'STARTTLS', 587], ['tls', 'TLS', 465], ['none', 'None', 25]] as [v, l, port]}
                <button role="radio" aria-checked={n.email.security === v} class:on={n.email.security === v} disabled={readOnly()} onclick={() => { n.email.security = v as typeof n.email.security; n.email.port = port as number }}>{l}</button>
              {/each}
            </div>
          </div>
        </div>
        <div class="grid2">
          <div class="field"><label for="eu">Username</label><input id="eu" class="input" autocomplete="off" bind:value={n.email.username} disabled={readOnly()} /></div>
          <div class="field"><label for="ew">Password</label><input id="ew" class="input" type="password" autocomplete="new-password" bind:value={n.email.password} disabled={readOnly()} /></div>
          <div class="field"><label for="ef">From</label><input id="ef" class="input mono" placeholder="gatenova@example.com" bind:value={n.email.from} disabled={readOnly()} class:invalid={e('notify.email.from')} /><span class="err">{e('notify.email.from')}</span></div>
          <div class="field"><label for="et">To</label><input id="et" class="input mono" placeholder="you@example.com" bind:value={to} disabled={readOnly()} class:invalid={e('notify.email.to') || errs.some(x => x.path.startsWith('notify.email.to['))} /><span class="err">{e('notify.email.to') || errs.find(x => x.path.startsWith('notify.email.to['))?.message || ''}</span></div>
        </div>
      {/if}
    </section>

    <section class="card card-pad stack">
      <div class="row"><div class="section-title grow">Webhooks</div><button class="btn sm" disabled={readOnly()} onclick={addHook}><Icon name="plus" size={15} />Add webhook</button></div>
      {#each n.webhooks as w, i}
        {@const f = formats.find(x => x.id === w.format)!}
        <div class="hook">
          <div class="hrow">
            <Toggle bind:checked={w.enabled} disabled={readOnly()} />
            <input class="input nm" aria-label="Name" bind:value={w.name} disabled={readOnly()} class:invalid={e(`notify.webhooks[${i}].name`)} />
            <select class="input fm" aria-label="Format" bind:value={w.format} disabled={readOnly()}>{#each formats as x}<option value={x.id}>{x.label}</option>{/each}</select>
            <button class="btn ghost icon" title="Remove" disabled={readOnly()} onclick={() => n.webhooks.splice(i, 1)}><Icon name="trash" size={16} /></button>
          </div>
          <span class="err">{e(`notify.webhooks[${i}].name`)}</span>
          <input class="input mono" aria-label="Webhook URL" placeholder="https://" bind:value={w.url} disabled={readOnly()} class:invalid={e(`notify.webhooks[${i}].url`)} />
          <span class="hint">{f.hint}</span><span class="err">{e(`notify.webhooks[${i}].url`)}</span>
        </div>
      {:else}
        <p class="muted small">Webhooks reach phone apps (ntfy), chat (Discord, Slack), or automation services. A receiver on your local network still gets alerts while the internet is down.</p>
      {/each}
    </section>

    <section class="card card-pad stack">
      <div class="section-title">What to send</div>
      {#each events as ev}
        <label class="ev"><input type="checkbox" bind:checked={n.events[ev.key]} disabled={readOnly()} /><span><b>{ev.label}</b><span class="muted">{ev.hint}</span></span></label>
      {/each}
      <div class="row wrap-row"><span>Report outages longer than</span><input class="input narrow mono" type="number" min="1" max="1440" aria-label="Minimum outage in minutes" bind:value={n.min_outage_minutes} disabled={readOnly()} class:invalid={e('notify.min_outage_minutes')} /><span>minutes</span></div>
      <span class="err">{e('notify.min_outage_minutes')}</span>
      <span class="hint">Reboots, redialing, and moved cables take less time than this and are not reported.</span>
    </section>

    <section class="card card-pad stack">
      <div class="section-title">Remote syslog</div>
      <Toggle bind:checked={sl.enabled} label="Forward logs to a syslog server" disabled={readOnly()} />
      {#if sl.enabled}
        <div class="grid3">
          <div class="field"><label for="ss">Server</label><input id="ss" class="input mono" placeholder="192.168.1.30" bind:value={sl.server} disabled={readOnly()} class:invalid={e('syslog.server')} /><span class="err">{e('syslog.server')}</span></div>
          <div class="field"><label for="sp">Port</label><input id="sp" class="input mono" type="number" bind:value={sl.port} disabled={readOnly()} class:invalid={e('syslog.port')} /><span class="err">{e('syslog.port')}</span></div>
          <div class="field"><span class="label">Protocol</span>
            <div class="seg" role="radiogroup" aria-label="Protocol">
              {#each ['udp', 'tcp'] as p}<button role="radio" aria-checked={sl.protocol === p} class:on={sl.protocol === p} disabled={readOnly()} onclick={() => (sl.protocol = p as 'udp' | 'tcp')}>{p.toUpperCase()}</button>{/each}
            </div>
          </div>
        </div>
        <span class="hint">Sends everything in the system journal as RFC 5424 syslog, including firewall log entries.</span>
      {/if}
    </section>

    {#if results}
      <div class="card card-pad stack">
        {#each results as r}<div class="row wrap res-row"><span class="badge {r.ok ? 'green' : 'red'}">{r.ok ? 'Sent' : 'Failed'}</span><b>{r.channel}</b><span class="muted small res-err">{r.error}</span></div>
        {:else}<span class="muted">Nothing to test: enable email or a webhook first.</span>{/each}
      </div>
    {/if}
    <div class="form-actions">
      <button class="btn" disabled={testing || readOnly()} onclick={test}><Icon name="bell" size={16} />{testing ? 'Sending…' : 'Send test'}</button>
      <button class="btn primary" disabled={readOnly()} onclick={save}>Save</button>
    </div>
  </div>
</div>

<style>
  .card .section-title { margin: 0; }
  .small { margin: 0; }
  .res-err { min-width: 0; overflow-wrap: anywhere; }
  .hook { display: flex; flex-direction: column; gap: 8px; padding: 12px; border: 1px solid var(--border); border-radius: 10px; }
  .hrow { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .hrow .nm { flex: 1; min-width: 120px; }
  .hrow .fm { width: 130px; flex: none; }
  .wrap-row { flex-wrap: wrap; }
  .ev { display: flex; gap: 10px; align-items: flex-start; cursor: pointer; }
  .ev input { margin-top: 4px; }
  .ev > span { display: flex; flex-direction: column; gap: 1px; font-size: 13.5px; }
  .ev .muted { font-size: 12.5px; }
  .narrow { width: 80px; }
</style>
