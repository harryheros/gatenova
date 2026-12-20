<script lang="ts">
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, readOnly } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { FieldError, IPTV, NIC } from '../lib/types'
  import Toggle from '../components/Toggle.svelte'

  const c = $derived(app.rs!.candidate)
  const fresh = (): IPTV => clone(app.rs!.candidate.iptv ?? { enabled: false })
  let form = $state(fresh())
  let tag = $state<number | undefined>()
  $effect(() => { app.rev; untrack(() => { form = fresh(); tag = form.vlan || undefined }) })
  let errs = $state<FieldError[]>([])
  let nics = $state<NIC[]>([])
  get<NIC[]>('/v1/nics').then(n => (nics = n)).catch(() => {})

  // Ports a WAN or LAN already uses (the set-top box needs one of its own).
  const usedBy = $derived.by(() => {
    const m = new Map<string, string>()
    for (const w of c.wans) m.set(w.device, w.name)
    for (const l of c.lans) {
      for (const d of l.devices) m.set(d, l.name)
      if (l.vlan && l.parent) m.set(l.parent, l.name)
    }
    return m
  })
  const free = $derived(nics.filter(n => !usedBy.has(n.name)))
  const running = $derived(app.rs!.running.iptv)
  const port = $derived(running?.enabled ? nics.find(n => n.name === running.port) : undefined)
  const linkSpeed = (n: NIC) => (n.speed_mbps >= 1000 ? `${n.speed_mbps / 1000} Gb/s` : `${n.speed_mbps} Mb/s`)

  function enable(on: boolean) {
    form.enabled = on
    if (!on) return
    form.wan ||= c.wans.find(w => w.enabled)?.id ?? c.wans[0]?.id
    form.port ||= free[0]?.name
  }
  async function save() {
    const f = clone(form)
    f.vlan = Number(tag) || 0
    errs = await saveCandidate(cf => { cf.iptv = f })
  }
  const e = (p: string) => fieldErr(errs, 'iptv.' + p)
</script>

<div class="page">
  <div class="page-head">
    <div><h1>IPTV</h1><p>Your provider's TV service on a port of its own, for the set-top box.</p></div>
  </div>
  <section class="card card-pad stack">
    <Toggle checked={form.enabled} disabled={readOnly()} label="Pass the TV service to a port" onchange={enable} />
    {#if form.enabled}
      <div class="grid3">
        <div class="field"><label for="tw">WAN</label>
          <select id="tw" class="input" bind:value={form.wan} disabled={readOnly()} class:invalid={e('wan')}>
            {#each c.wans as w}<option value={w.id}>{w.name} · {w.device}</option>{/each}
          </select><span class="err">{e('wan')}</span></div>
        <div class="field"><label for="tv">TV VLAN</label>
          <input id="tv" class="input" type="number" min="1" max="4094" bind:value={tag} disabled={readOnly()} class:invalid={e('vlan')} />
          <span class="err">{e('vlan')}</span></div>
        <div class="field"><label for="tp">Set-top box port</label>
          <select id="tp" class="input" bind:value={form.port} disabled={readOnly()} class:invalid={e('port')}>
            {#each nics as n}<option value={n.name} disabled={usedBy.has(n.name)}>{n.name}{usedBy.has(n.name) ? ` · ${usedBy.get(n.name)}` : ''}</option>{/each}
            {#if form.port && !nics.some(n => n.name === form.port)}<option value={form.port}>{form.port}</option>{/if}
          </select>
          {#if nics.length && !free.length}<span class="hint">Every port is in use. Free one under Interfaces › LAN.</span>{/if}
          <span class="err">{e('port')}</span></div>
      </div>
      {#if port}
        <div class="row link"><span class="muted">Set-top box</span>
          {#if port.carrier}<span class="badge green"><span class="dot green"></span>Linked · {linkSpeed(port)}</span>{:else}<span class="badge">No link</span>{/if}
        </div>
      {/if}
      <p class="muted small">The set-top box talks to your provider directly: it is not on your network, and GateNova's firewall does not filter its traffic.</p>
    {/if}
    {#if !readOnly()}<div class="form-actions"><button class="btn primary" onclick={save}>Save</button></div>{/if}
  </section>
</div>

<style>
  .hint { font-size: 12.5px; color: var(--dim); }
  .small { font-size: 12.5px; margin: 0; }
  .link { gap: 10px; font-size: 13.5px; }
</style>
