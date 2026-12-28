<script lang="ts">
  import { app, applyPending, saveCandidate, clone } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import type { NIC, WAN, FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Logo from '../components/Logo.svelte'
  import { wanTag, setWanTag } from '../lib/net'

  let step = $state(1)
  let nics = $state<NIC[]>([])
  const cand = clone(app.rs!.candidate)
  let wan = $state<WAN>(clone(cand.wans[0]))
  let lanAddr = $state(cand.lans[0].address)
  let lanDevs = $state<string[]>([...cand.lans[0].devices])
  let dhcpOn = $state(cand.lans[0].dhcp.enabled && cand.lans[0].dhcp.mode !== 'relay')
  let dhcpStart = $state(cand.lans[0].dhcp.start)
  let dhcpEnd = $state(cand.lans[0].dhcp.end)
  let lastLanPrefix = $state(cand.lans[0].address.replace(/\.\d+\/\d+$/, ''))
  let tag = $state<number | undefined>(wanTag(cand.wans[0]) || undefined)
  let errs = $state<FieldError[]>([])
  let busy = $state(false)
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone

  get<NIC[]>('/v1/nics').then(n => (nics = n)).catch(() => {})

  function linkLabel(n: NIC) {
    return n.carrier ? `linked ${n.speed_mbps >= 1000 ? n.speed_mbps / 1000 + ' Gb/s' : n.speed_mbps + ' Mb/s'}` : 'No link'
  }

  function setType(t: WAN['type']) {
    errs = []
    wan.type = t
    if (t === 'pppoe' && !wan.pppoe) wan.pppoe = { username: '', password: '', service: '', vlan: 0 }
    if (t === 'static' && !wan.static) wan.static = { address: '', gateway: '', dns: [] }
  }

  function nextFrom1() {
    const nextErrs: FieldError[] = []
    if (wan.type === 'pppoe' && wan.pppoe) {
      if (!wan.pppoe.username.trim()) nextErrs.push({ path: 'wans[0].pppoe.username', message: 'Username is required.' })
      if (!wan.pppoe.password) nextErrs.push({ path: 'wans[0].pppoe.password', message: 'Password is required.' })
    } else if (wan.type === 'static' && wan.static) {
      if (!wan.static.address.trim()) nextErrs.push({ path: 'wans[0].static.address', message: 'IP address / prefix is required.' })
      if (!wan.static.gateway.trim()) nextErrs.push({ path: 'wans[0].static.gateway', message: 'Gateway is required.' })
    }
    errs = nextErrs
    if (!nextErrs.length) step = 2
  }

  function dhcpRange(addr: string): [string, string] | null {
    const m = addr.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/24$/)
    if (!m) return null
    const host = Number(m[4])
    const start = host === 20 ? 21 : 20
    const end = host === 250 ? 249 : 250
    return [`${m[1]}.${m[2]}.${m[3]}.${start}`, `${m[1]}.${m[2]}.${m[3]}.${end}`]
  }

  function onLanAddrInput() {
    const m = lanAddr.trim().match(/^(\d+\.\d+\.\d+)\.\d+\/24$/)
    if (!m || m[1] === lastLanPrefix) return
    const prev = lastLanPrefix + '.'
    const next = m[1] + '.'
    const swap = (ip: string, defLast: number) =>
      ip.startsWith(prev) ? next + ip.slice(prev.length) : `${next}${defLast}`
    dhcpStart = swap(dhcpStart.trim(), 20)
    dhcpEnd = swap(dhcpEnd.trim(), 250)
    lastLanPrefix = m[1]
  }

  function expandBound(val: string, addr: string): string {
    const s = val.trim()
    const m = addr.trim().match(/^(\d+\.\d+\.\d+)\.\d+\/24$/)
    if (m && /^\d{1,3}$/.test(s)) return `${m[1]}.${s}`
    return s
  }

  async function finish() {
    busy = true
    errs = await saveCandidate(c => {
      c.system.timezone = tz || c.system.timezone
      c.wans[0] = { ...wan, enabled: true }
      setWanTag(c.wans[0], Number(tag) || 0)
      if (wan.type !== 'pppoe') delete c.wans[0].pppoe
      if (wan.type !== 'static') delete c.wans[0].static
      const l = c.lans[0]
      if (l.address !== lanAddr) {
        l.address = lanAddr
        l.dhcp.static_leases = []
      }
      l.devices = lanDevs.filter(d => d !== wan.device)
      if (dhcpOn || l.dhcp.mode !== 'relay') { l.dhcp.enabled = dhcpOn; delete l.dhcp.mode }
      if (dhcpOn) {
        const fallback = dhcpRange(lanAddr)
        l.dhcp.start = expandBound(dhcpStart, lanAddr) || fallback?.[0] || l.dhcp.start
        l.dhcp.end = expandBound(dhcpEnd, lanAddr) || fallback?.[1] || l.dhcp.end
      }
    }, '')
    if (errs.length) { busy = false; step = errs.some(e => e.path.startsWith('lans')) ? 2 : 1; return }
    if (app.latest?.changes.length) await applyPending()
    busy = false
    if (!app.latest?.changes.length || app.latest.confirm || app.review) app.wizard = false
  }
  const e = (p: string) => errs.find(x => x.path === p)?.message ?? ''
  const vlanErrPath = () => (wan.type === 'pppoe' ? 'wans[0].pppoe.vlan' : 'wans[0].vlan')
</script>

<div class="backdrop">
  <div class="card box">
    <div class="top"><Logo size={28} /><b>Quick setup</b><span class="steps">Step {step} of 3</span>
      <button class="btn ghost sm" onclick={() => (app.wizard = false)}>Skip</button></div>
    <div class="prog"><i style="width:{(step / 3) * 100}%"></i></div>

    {#if step === 1}
      <h2>How do you connect to the internet?</h2>
      <p class="muted">Most cable and fiber modems use DHCP. Choose PPPoE if your ISP gave you a username and password.</p>
      <div class="choices">
        {#each [['dhcp', 'DHCP', 'Automatic'], ['pppoe', 'PPPoE', 'Username and password'], ['static', 'Static IP', 'Fixed address from ISP']] as [id, t, d]}
          <button class="choice" class:on={wan.type === id} onclick={() => setType(id as WAN['type'])}><b>{t}</b><span>{d}</span></button>
        {/each}
      </div>
      <div class="grid2">
        <div class="field">
          <label for="wd">WAN port (to modem)</label>
          <select id="wd" class="input" bind:value={wan.device}>
            {#each nics as n}<option value={n.name}>{n.name} — {linkLabel(n)}</option>{/each}
            {#if !nics.some(n => n.name === wan.device)}<option value={wan.device}>{wan.device}</option>{/if}
          </select>
        </div>
        <div class="field"><label for="pv">VLAN tag (only if your ISP requires one)</label><input id="pv" class="input" type="number" min="1" max="4094" bind:value={tag} placeholder="None" class:invalid={e(vlanErrPath())} /><span class="err">{e(vlanErrPath())}</span></div>
      </div>
      {#if wan.type === 'pppoe' && wan.pppoe}
        <div class="grid2">
          <div class="field"><label for="pu">Username</label><input id="pu" class="input" class:invalid={e('wans[0].pppoe.username')} bind:value={wan.pppoe.username} autocomplete="off" /><span class="err">{e('wans[0].pppoe.username')}</span></div>
          <div class="field"><label for="pp">Password</label><input id="pp" class="input" type="password" class:invalid={e('wans[0].pppoe.password')} bind:value={wan.pppoe.password} autocomplete="off" /><span class="err">{e('wans[0].pppoe.password')}</span></div>
        </div>
      {/if}
      {#if wan.type === 'static' && wan.static}
        <div class="grid2">
          <div class="field"><label for="sa">IP address / prefix</label><input id="sa" class="input mono" placeholder="203.0.113.10/24" class:invalid={e('wans[0].static.address')} bind:value={wan.static.address} /><span class="err">{e('wans[0].static.address')}</span></div>
          <div class="field"><label for="sg">Gateway</label><input id="sg" class="input mono" placeholder="203.0.113.1" class:invalid={e('wans[0].static.gateway')} bind:value={wan.static.gateway} /><span class="err">{e('wans[0].static.gateway')}</span></div>
        </div>
      {/if}
      <div class="foot"><div class="grow"></div><button class="btn primary" onclick={nextFrom1}>Continue <Icon name="chevron" size={15} /></button></div>

    {:else if step === 2}
      <h2>Your local network</h2>
      <p class="muted">GateNova's address on your LAN and the ports devices plug into.</p>
      <div class="field"><label for="la">LAN address</label><input id="la" class="input mono" bind:value={lanAddr} oninput={onLanAddrInput} class:invalid={e('lans[0].address')} /><span class="err">{e('lans[0].address')}</span>
        <span class="hint">If you change this, you'll reconnect at the new address after applying.</span></div>
      <div class="field"><span class="label">LAN ports</span>
        <div class="ports">
          {#each nics.filter(n => n.name !== wan.device) as n}
            <label class="port"><input type="checkbox" value={n.name} bind:group={lanDevs} /><span>{n.name}</span><span class="dot" class:green={n.carrier}></span></label>
          {/each}
        </div>
        <span class="err">{e('lans[0].devices')}</span>
      </div>
      <label class="row"><input type="checkbox" bind:checked={dhcpOn} /> Hand out addresses to devices (DHCP server)</label>
      {#if dhcpOn}
        <div class="grid2">
          <div class="field"><label for="ds">DHCP start IP</label><input id="ds" class="input mono" bind:value={dhcpStart} placeholder="192.168.1.20" class:invalid={e('lans[0].dhcp.start')} /><span class="err">{e('lans[0].dhcp.start')}</span></div>
          <div class="field"><label for="de">DHCP end IP</label><input id="de" class="input mono" bind:value={dhcpEnd} placeholder="192.168.1.250" class:invalid={e('lans[0].dhcp.end')} /><span class="err">{e('lans[0].dhcp.end')}</span></div>
        </div>
      {/if}
      <div class="foot"><button class="btn" onclick={() => (step = 1)}>Back</button><div class="grow"></div><button class="btn primary" onclick={() => (step = 3)}>Continue <Icon name="chevron" size={15} /></button></div>

    {:else}
      <h2>Ready to go</h2>
      <ul class="sum">
        <li><span>Internet</span><b>{wan.type === 'dhcp' ? 'DHCP' : wan.type === 'pppoe' ? 'PPPoE' : 'Static IP'} on {wan.device}</b></li>
        <li><span>LAN</span><b class="mono">{lanAddr}</b></li>
        <li><span>DHCP server</span><b class="mono">{dhcpOn ? `${expandBound(dhcpStart, lanAddr)} – ${expandBound(dhcpEnd, lanAddr)}` : 'Off'}</b></li>
        <li><span>Time zone</span><b>{tz}</b></li>
        <li><span>Firewall</span><b>Inbound blocked, LAN allowed out</b></li>
      </ul>
      <div class="foot"><button class="btn" onclick={() => (step = 2)}>Back</button><div class="grow"></div>
        <button class="btn primary" disabled={busy} onclick={finish}>{busy ? 'Applying…' : 'Apply and finish'}</button></div>
    {/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed; inset: 0; z-index: 45; background: var(--bg); display: flex; flex-direction: column; overflow: auto; -webkit-overflow-scrolling: touch; overscroll-behavior: contain;
    padding: max(20px, env(safe-area-inset-top)) max(20px, env(safe-area-inset-right)) max(20px, env(safe-area-inset-bottom)) max(20px, env(safe-area-inset-left));
  }
  .box { width: min(600px, 100%); margin: auto; padding: 24px 28px 22px; display: flex; flex-direction: column; gap: 14px; }
  .top { display: flex; align-items: center; gap: 10px; }
  .steps { margin-left: auto; color: var(--dim); font-size: 13px; }
  .prog { height: 3px; background: var(--track); border-radius: 3px; overflow: hidden; }
  .prog i { display: block; height: 100%; background: var(--accent); transition: width .25s; }
  h2 { margin: 8px 0 0; font-size: 20px; }
  p { margin: -6px 0 0; font-size: 13.5px; }
  .choices { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
  .choice { display: flex; flex-direction: column; gap: 3px; text-align: left; padding: 14px; border-radius: 12px; border: 1px solid var(--border-2); background: var(--field); cursor: pointer; color: inherit; }
  .choice span { font-size: 12.5px; color: var(--muted); }
  .choice.on { border-color: var(--accent); background: var(--accent-soft); box-shadow: 0 0 0 1px var(--accent); }
  .ports { display: flex; flex-wrap: wrap; gap: 8px; }
  .port { display: inline-flex; align-items: center; gap: 8px; padding: 8px 12px; border: 1px solid var(--border-2); border-radius: 10px; background: var(--field); cursor: pointer; }
  .foot { display: flex; gap: 10px; margin-top: 6px; }
  .sum { list-style: none; margin: 0; padding: 0; border: 1px solid var(--border); border-radius: 12px; }
  .sum li { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; padding: 11px 14px; font-size: 14px; }
  .sum li + li { border-top: 1px solid var(--border); }
  .sum span { color: var(--muted); flex: none; }
  .sum b { text-align: right; min-width: 0; overflow-wrap: anywhere; }
  @media (max-width: 560px) { .choices { grid-template-columns: 1fr; } }
  @media (max-width: 480px) { .backdrop { padding: max(12px, env(safe-area-inset-top)) max(12px, env(safe-area-inset-right)) max(12px, env(safe-area-inset-bottom)) max(12px, env(safe-area-inset-left)); } .box { padding: 18px 16px; } }
</style>
