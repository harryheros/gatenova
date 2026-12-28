<script lang="ts">
  import { app, applyChanges, applyPending, discardChanges, reviewChanges, reapplySettings, logout, go, ask, toast } from '../lib/store.svelte'
  import { post } from '../lib/api'
  import { duration, bps, lossPct } from '../lib/format'
  import Icon from './Icon.svelte'
  import Modal from './Modal.svelte'
  import Logo from './Logo.svelte'
  import Search from './Search.svelte'
  import TopMenu from './TopMenu.svelte'
  import { chipsThatFit } from '../lib/chart'
  import { tick } from 'svelte'
  import { theme, setTheme, setGlass, setLayout, type ThemePref, type LayoutPref } from '../lib/theme.svelte'

  function applyReviewed() {
    if (!app.review) return
    const id = app.review.draft_id
    app.review = null
    void applyChanges(id)
  }
  let menu = $state(false)
  const changes = $derived(app.rs?.changes ?? [])
  // Problems from the health summary (a line down, a stopped service, a
  // full disk...), not just the lines.
  const alerts = $derived(app.status?.health ? app.status.health.checks.filter(c => c.level !== 'healthy').length : 0)
  // As many line chips as the width allows; lines with a problem come
  // first so a hidden one is never the one that is down, and a "+N" chip
  // says how many more there are.
  let width = $state(typeof window === 'undefined' ? 1440 : window.innerWidth)
  // The top menu layout carries the menu in this bar, leaving less room.
  const top = $derived(theme.layout === 'top')
  // Side menu: as many chips as fit in the room left in the bar, measured
  // (names and rates differ in width); a "+N" chip stands for the rest.
  let box = $state<HTMLElement>()
  let boxW = $state(0)
  let chipW = $state<number[]>([])
  const fit = $derived(chipsThatFit(chipW, boxW))
  const limit = $derived(top ? (width >= 1900 ? 2 : width >= 1720 ? 1 : 0) : fit)
  const modes: [ThemePref, string, string][] = [['light', 'sun', 'Light'], ['dark', 'moon', 'Dark'], ['system', 'monitor', 'System']]
  const layouts: [LayoutPref, string, string][] = [['side', 'layoutSide', 'Side menu'], ['top', 'layoutTop', 'Top menu']]
  // A line in trouble first; one disconnected by hand last, it is no news.
  const rank = (w: { state: string; active: boolean; disconnected?: boolean }) => (w.disconnected ? 3 : w.state === 'down' || w.state === 'connecting' ? 0 : w.active ? 1 : 2)
  const allWans = $derived((app.status?.wans ?? []).filter(w => w.enabled).sort((a, b) => rank(a) - rank(b) || a.priority - b.priority))
  const wans = $derived(allWans.slice(0, limit))
  const more = $derived(allWans.slice(limit))
  $effect(() => {
    // Measure again when the lines or their figures change.
    allWans.map(w => w.name + w.state + short(w.rx_bps) + short(w.tx_bps)).join()
    tick().then(() => { chipW = [...(box?.querySelectorAll<HTMLElement>('.measure > .wan') ?? [])].map(e => Math.ceil(e.getBoundingClientRect().width)) })
  })
  // 93.7M rather than 93.7 Mbps: the chips stay narrow and steady.
  const short = (v: number) => v >= 1e9 ? (v / 1e9).toFixed(1) + 'G' : v >= 1e6 ? (v / 1e6).toFixed(1) + 'M' : v >= 1e3 ? Math.round(v / 1e3) + 'K' : Math.round(v) + ''

  async function rebootForUpdate() {
    const v = app.status?.update_installed
    if (!(await ask('Reboot', `Reboot GateNova to switch to version ${v}? Internet access stops for about a minute.`, 'Reboot'))) return
    try { await post('/v1/system/reboot'); toast('info', 'Rebooting…') }
    catch (e) { toast('err', (e as Error).message) }
  }
</script>

<header class="top" class:tl={top}>
  <button class="btn ghost icon burger" aria-label="Menu" onclick={() => (app.navOpen = true)}><Icon name="menu" size={22} /></button>
  <a class="mbrand" href="#/"><Logo size={30} /><span>GateNova</span></a>
  {#if top}
    <a class="tbrand wide" href="#/" aria-label="GateNova"><Logo size={28} /><span>GateNova</span></a>
    <div class="wide tmw"><TopMenu /></div>
  {:else}
    <div class="wide sbox"><Search /></div>
  {/if}
  {#snippet chip(w: typeof allWans[number])}
    <span class="dot" class:green={w.state === 'up'} class:amber={w.state === 'connecting'} class:red={w.state === 'down' && !w.disconnected}></span>
    <b>{w.name}</b>
    {#if w.state === 'up'}
      <span class="rate"><Icon name="down" size={12} />{short(w.rx_bps)}</span><span class="rate"><Icon name="up" size={12} />{short(w.tx_bps)}</span>
    {:else}<span class="st" class:off={w.disconnected}>{w.state === 'connecting' ? 'Connecting' : w.disconnected ? 'Disconnected' : 'Down'}</span>{/if}
  {/snippet}
  {#if (limit || !top) && allWans.length}
    <div class="wans wide" class:fill={!top} bind:this={box} bind:clientWidth={boxW}>
      {#if !top}<div class="measure" aria-hidden="true">{#each allWans as w}<span class="wan">{@render chip(w)}</span>{/each}</div>{/if}
      {#each wans as w}
        <a class="wan" href="#/routing/gateways" title="{w.name}: {w.state}{w.ipv4 ? ' · ' + w.ipv4 : ''} · down {bps(w.rx_bps)}, up {bps(w.tx_bps)}{w.state === 'up' ? ` · ${w.latency_ms.toFixed(1)} ms, jitter ${w.jitter_ms.toFixed(1)} ms, loss ${lossPct(w.loss_pct)}` : ''}">
          {@render chip(w)}
        </a>
      {/each}
      {#if more.length && wans.length}
        <a class="wan more" href="#/routing/gateways" title={more.map(w => `${w.name}: ${w.state}`).join(', ')}>+{more.length}</a>
      {/if}
    </div>
  {/if}
  {#if top || !allWans.length}<div class="grow"></div>{/if}
  {#if top}
    <div class="wide tsearch" class:full={width >= 1580}><Search compact={width < 1580} /></div>
  {:else if app.status}
    <div class="pill"><span class="dot green"></span>Uptime: {duration(app.status.system.uptime_sec)}</div>
  {/if}
  {#if app.status?.system.dry_run}<span class="badge amber demo" title="Changes are simulated">Demo</span>{/if}
  <button class="btn ghost icon bell" aria-label={alerts ? `Events (${alerts} active)` : 'Events'} title={alerts ? `${alerts} active ${alerts === 1 ? 'alert' : 'alerts'}` : 'Events'} onclick={() => go('/status/events')}><Icon name="bell" size={20} />{#if alerts}<span class="nb">{alerts}</span>{/if}</button>
  <div class="menu-wrap">
    <button class="user" onclick={() => (menu = !menu)} aria-expanded={menu} aria-haspopup="menu">
      <span class="avatar"><Icon name="user" size={16} /></span><span class="uname">{app.me?.name ?? 'admin'}</span>{#if app.me?.role === 'viewer'}<span class="badge ro">Read-only</span>{/if}<Icon name="chevronDown" size={14} />
    </button>
    {#if menu}
      <div class="menu card">
        <div class="mlabel">Appearance</div>
        <div class="appear" role="radiogroup" aria-label="Appearance">
          {#each modes as [m, ic, label]}
            <button role="radio" aria-checked={theme.pref === m} class:on={theme.pref === m} onclick={() => setTheme(m)}><Icon name={ic} size={15} /><span>{label}</span></button>
          {/each}
        </div>
        <div class="appear" role="radiogroup" aria-label="Surface">
          {#each [true, false] as glass}
            <button role="radio" aria-checked={theme.glass === glass} class:on={theme.glass === glass} onclick={() => setGlass(glass)}>{glass ? 'Glass' : 'Classic'}</button>
          {/each}
        </div>
        <div class="appear lay" role="radiogroup" aria-label="Menu">
          {#each layouts as [l, ic, label]}
            <button role="radio" aria-checked={theme.layout === l} class:on={theme.layout === l} onclick={() => setLayout(l)}><Icon name={ic} size={15} /><span>{label}</span></button>
          {/each}
        </div>
        <div class="msep"></div>
        <button onclick={() => { menu = false; go('/system/admin') }}><Icon name="key" size={16} />Account and password</button>
        <button onclick={() => { menu = false; logout() }}><Icon name="logout" size={16} />Sign out</button>
        {#if app.status}
          <div class="msep"></div>
          <div class="minfo"><span class="dot green"></span>Up {duration(app.status.system.uptime_sec)}<span class="ver">GateNova {app.status.system.version}</span></div>
        {/if}
      </div>
    {/if}
  </div>
</header>

{#if app.rs && (app.rs.degraded || (app.rs.recovery_warning && !changes.length && !app.rs.confirm))}
  <div class="pending" class:degraded={!!app.rs.degraded} class:partial={!app.rs.degraded} class:tl={top} role={app.rs.degraded ? 'alert' : 'status'}>
    <Icon name="alert" size={18} />
    {#if app.rs.degraded}
      <span class="ptxt"><b>Settings not fully loaded.</b> {app.rs.degraded.reason.replace(/\.+$/, '')}. Parts of the system may still run the previous failed change.</span>
    {:else}
      <span class="ptxt">{app.rs.recovery_warning}</span>
    {/if}
    <div class="grow"></div>
    {#if app.me?.role !== 'viewer'}
      <button class="btn primary sm" disabled={app.applying} onclick={reapplySettings}>{app.applying ? 'Loading…' : 'Load saved settings'}</button>
    {/if}
  </div>
{:else if changes.length && !app.rs?.confirm && app.me?.role !== 'viewer'}
  <div class="pending" class:tl={top}>
    <Icon name="info" size={18} />
    <span class="ptxt"><b>{changes.length}</b> pending {changes.length === 1 ? 'change' : 'changes'}<span class="long">&nbsp;not applied yet</span></span>
    <button class="btn ghost sm" onclick={reviewChanges}>Review</button>
    <div class="grow"></div>
    <button class="btn sm" onclick={discardChanges}>Discard</button>
    <button class="btn primary sm" disabled={app.applying} onclick={applyPending}>
      {app.applying ? 'Applying…' : 'Apply changes'}
    </button>
  </div>
{:else if app.status?.update_installed && !app.rs?.confirm}
  <div class="pending upd-ready" class:tl={top} role="status">
    <Icon name="check" size={18} />
    <span class="ptxt"><b>GateNova {app.status.update_installed} is installed.</b> Reboot to switch to the new version.</span>
    <div class="grow"></div>
    <button class="btn ghost sm" onclick={() => go('/system/update')}>Update &amp; Power</button>
    {#if app.me?.role !== 'viewer'}
      <button class="btn primary sm" onclick={rebootForUpdate}><Icon name="power" size={14} />Reboot now</button>
    {/if}
  </div>
{/if}
{#if app.rs?.running.ha?.enabled && app.rs.running.ha.role === 'standby'}
  <!-- Changes made on the standby are replaced at the primary's next sync. -->
  <div class="standby" class:tl={top} role="note">
    <Icon name="info" size={16} />
    <span>This node is the High Availability standby. Its settings come from the primary node; changes made here are replaced at the next sync.</span>
    <button class="btn ghost sm" onclick={() => go('/system/ha')}>High Availability</button>
  </div>
{/if}

{#if app.review}
  <Modal title="Pending changes" onclose={() => (app.review = null)}>
    <ul class="changes">
      {#each app.review.changes as c}<li>{c.text}</li>{/each}
    </ul>
    {#if app.review.needs_confirm}
      <div class="callout"><Icon name="info" /><div>Pending changes affect how GateNova is reached. After applying, confirm within {app.review.confirm_seconds || app.review.candidate.management.confirm_seconds} seconds or the previous settings come back automatically.</div></div>
    {/if}
    {#snippet footer()}
      <button class="btn" onclick={() => (app.review = null)}>Close</button>
      <button class="btn primary" onclick={applyReviewed} disabled={app.applying}>Apply changes</button>
    {/snippet}
  </Modal>
{/if}

<svelte:window bind:innerWidth={width} onkeydown={(e) => { if (e.key === 'Escape' && menu) menu = false }} onclick={(e) => { if (menu && !(e.target as HTMLElement).closest('.menu-wrap')) menu = false }} />

<style>
  .ro { height: 19px; font-size: 11px; }
  .top { display: flex; align-items: center; gap: 12px; padding: 14px 32px; border-bottom: 1px solid var(--border); background: var(--topbar); backdrop-filter: saturate(180%) blur(18px); position: sticky; top: 0; z-index: 20; }
  .burger { display: none; }
  .wans { display: flex; gap: 8px; min-width: 0; }
  .wans.fill { flex: 1 1 0; position: relative; overflow: hidden; }
  .measure { position: absolute; left: 0; top: 0; display: flex; gap: 8px; visibility: hidden; pointer-events: none; }
  .wan { flex: none; }
  .wan { display: inline-flex; align-items: center; gap: 7px; height: 34px; padding: 0 11px; border: 1px solid var(--border); border-radius: 8px; color: var(--text); font-size: 13px; white-space: nowrap; background: var(--card); }
  .wan:hover { border-color: var(--accent-line); color: var(--text); }
  .wan b { font-weight: 600; }
  .rate { display: inline-flex; align-items: center; gap: 2px; color: var(--muted); font-variant-numeric: tabular-nums; min-width: 46px; }
  .rate :global(svg) { color: var(--dim); }
  .st { color: var(--red-text); font-weight: 500; }
  .st.off { color: var(--muted); font-weight: 400; }
  .wan.more { color: var(--muted); font-weight: 600; padding: 0 11px; }
  .sbox { flex: 0 1 280px; min-width: 170px; }
  .mbrand { display: none; }
  .bell { position: relative; }
  .nb { position: absolute; top: 1px; right: 0; min-width: 16px; height: 16px; padding: 0 4px; border-radius: 8px; background: var(--red); color: #fff; font-size: 10.5px; font-weight: 700; display: grid; place-items: center; border: 2px solid var(--card); }
  .pill { white-space: nowrap; display: inline-flex; align-items: center; gap: 9px; font-size: 13px; color: var(--muted); padding: 0 12px; height: 32px; border-right: 1px solid var(--border); }
  .user { display: inline-flex; align-items: center; gap: 8px; background: none; border: 0; color: var(--text); cursor: pointer; padding: 4px 6px; border-radius: 8px; font-weight: 500; }
  .user:hover { background: var(--card-2); }
  .avatar { width: 28px; height: 28px; border-radius: 50%; border: 1px solid var(--border-2); display: grid; place-items: center; color: var(--muted); }
  .menu-wrap { position: relative; }
  .menu { position: absolute; right: 0; top: calc(100% + 8px); width: min(264px, 90vw); max-height: calc(100dvh - 90px); overflow-y: auto; padding: 6px; z-index: 40; box-shadow: var(--shadow-lg); animation: drop .12s ease-out; }
  @keyframes drop { from { opacity: 0; transform: translateY(-4px) scale(0.98); } }
  @media (prefers-reduced-motion: reduce) { .menu { animation: none; } }
  .mlabel { padding: 6px 10px 6px; font-size: 11.5px; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; color: var(--dim); }
  .appear { display: flex; gap: 2px; margin: 0 4px 6px; padding: 3px; border-radius: 9px; background: var(--card-2); border: 1px solid var(--border); }
  .appear button { flex: 1; display: inline-flex; align-items: center; justify-content: center; gap: 5px; height: 28px; padding: 0 4px; border: 0; border-radius: 6px; background: none; color: var(--muted); font-size: 12px; font-weight: 500; cursor: pointer; white-space: nowrap; }
  .appear button:hover { color: var(--text); background: none; }
  .appear button.on { background: var(--card); color: var(--text); box-shadow: var(--shadow); }
  .msep { height: 1px; background: var(--border); margin: 6px 4px; }
  .minfo { display: flex; align-items: center; gap: 8px; padding: 6px 10px 4px; font-size: 12.5px; color: var(--muted); }
  .minfo .ver { margin-left: auto; color: var(--dim); }
  .tbrand { display: flex; align-items: center; gap: 10px; margin-right: 14px; color: var(--text); font-size: 19px; font-weight: 650; letter-spacing: -0.01em; white-space: nowrap; }
  .tbrand:hover { color: var(--text); }
  .tbrand :global(.logo) { filter: var(--logo-glow); }
  .tmw { min-width: 0; align-self: stretch; display: flex; align-items: center; }
  .tsearch { position: relative; display: flex; align-items: center; }
  .tsearch.full { flex: 0 1 240px; min-width: 180px; }
  /* Top menu: the bar lines up with the centred page below it. */
  /* Top menu: the menu never shrinks; narrower screens drop, in turn, the
     line chips, the search box (a button instead), the name next to the
     logo and the account name. */
  .top.tl, .pending.tl { padding-left: 32px; padding-right: 32px; }
  .top.tl { gap: 8px; }
  .top.tl .tmw { flex: none; }
  @media (max-width: 1340px) { .top.tl .tbrand span { display: none; } .top.tl .tbrand { margin-right: 4px; } }
  @media (max-width: 1240px) { .top.tl .uname { display: none; } }
  @media (max-width: 1160px) { .top.tl, .pending.tl { padding-left: 18px; padding-right: 18px; } }
  .menu > button { display: flex; align-items: center; gap: 10px; width: 100%; background: none; border: 0; padding: 9px 10px; border-radius: 8px; color: var(--text); cursor: pointer; text-align: left; }
  .menu > button:hover { background: var(--card-2); }
  .pending { display: flex; align-items: center; gap: 10px; padding: 10px 32px; background: linear-gradient(var(--accent-soft), var(--accent-soft)), var(--card); border-bottom: 1px solid var(--accent-line); color: var(--text); position: sticky; top: 65px; z-index: 19; flex-wrap: wrap; }
  .pending :global(svg) { color: var(--accent-text); }
  .pending.degraded { background: linear-gradient(var(--red-soft), var(--red-soft)), var(--card); border-bottom-color: var(--red); }
  .pending.degraded :global(svg) { color: var(--red-text); }
  .pending.partial { background: linear-gradient(var(--amber-soft), var(--amber-soft)), var(--card); border-bottom-color: var(--amber); }
  .pending.partial :global(svg) { color: var(--amber-text); }
  .pending.upd-ready { background: linear-gradient(var(--green-soft), var(--green-soft)), var(--card); border-bottom-color: var(--green); }
  .pending.upd-ready :global(svg) { color: var(--green-text, var(--green)); }
  .pending.upd-ready .ptxt { white-space: normal; }
  .standby { display: flex; align-items: center; gap: 10px; padding: 8px 32px; background: var(--card-2); border-bottom: 1px solid var(--border); color: var(--muted); font-size: 13px; flex-wrap: wrap; }
  .standby :global(svg) { color: var(--accent-text); flex: none; }
  .standby span { flex: 1; min-width: 200px; }
  .changes { margin: 0 0 14px; padding-left: 18px; display: flex; flex-direction: column; gap: 6px; }
  @media (max-width: 1000px) {
    .wide { display: none; }
    .lay { display: none; }
    .top.tl, .pending.tl { padding-left: 14px; padding-right: 14px; }
    .burger { display: inline-flex; }
    /* The line chips are hidden here; the bell keeps to the right edge. */
    .bell { margin-left: auto; }
    .demo { margin-left: auto; }
    .demo + .bell { margin-left: 0; }
    .mbrand { display: flex; align-items: center; gap: 9px; position: absolute; left: 50%; transform: translateX(-50%); color: var(--text); font-size: 20px; font-weight: 650; letter-spacing: -0.01em; }
    .top, .pending, .standby { padding-left: 14px; padding-right: 14px; }
    .pill { display: none; }
  }
  @media (max-width: 380px) { .mbrand span { display: none; } }
  @media (max-width: 760px), (max-height: 520px) and (max-width: 1000px) {
    .top { padding-top: 12px; padding-bottom: 12px; padding-top: calc(12px + env(safe-area-inset-top)); padding-left: max(14px, env(safe-area-inset-left)); padding-right: max(14px, env(safe-area-inset-right)); }
    .user { display: none; }
    .demo { height: 19px; font-size: 10.5px; padding: 0 6px; }
    .pending { top: calc(57px + env(safe-area-inset-top)); padding-top: 8px; padding-bottom: 8px; padding-left: max(14px, env(safe-area-inset-left)); padding-right: max(14px, env(safe-area-inset-right)); gap: 8px; flex-wrap: wrap; font-size: 13px; }
    .pending.degraded, .pending.partial { flex-wrap: wrap; }
    .pending.degraded .ptxt, .pending.partial .ptxt { white-space: normal; }
    .pending .long { display: none; }
    .pending :global(svg) { display: none; }
    .ptxt { white-space: nowrap; }
  }
</style>
