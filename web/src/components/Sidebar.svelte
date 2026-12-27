<script lang="ts">
  import SectionIcon from './SectionIcon.svelte'
  import { app, logout, go } from '../lib/store.svelte'
  import Icon from './Icon.svelte'
  import Logo from './Logo.svelte'
  import { theme, setTheme, setGlass, type ThemePref } from '../lib/theme.svelte'
  import { nav, type Group } from '../lib/nav'
  import { headline } from '../lib/health'

  const modes: [ThemePref, string, string][] = [['light', 'sun', 'Light'], ['dark', 'moon', 'Dark'], ['system', 'monitor', 'System']]

  let open = $state<Record<string, boolean>>({})
  const activeGroup = $derived(nav.find(g => g.path === app.route || g.items?.some(i => i.path === app.route))?.label)
  const isOpen = (g: Group) => open[g.label] ?? g.label === activeGroup
  const health = $derived(app.statusFailed ? { level: 'warning', title: 'Status unavailable', sub: 'Retrying…', page: '/' } : headline(app.status?.health))
</script>

<svelte:window onkeydown={(e) => { if (e.key === 'Escape' && app.navOpen) app.navOpen = false }} />
<aside class:open={app.navOpen}>
  <a class="brand" href="#/" onclick={() => (app.navOpen = false)}>
    <Logo size={32} />
    <span class="btxt">
      <b>GateNova</b>
      <small>Firewall OS v{app.rs?.version ?? app.status?.system.version ?? '1.3.10'}</small>
    </span>
  </a>

  <nav aria-label="Sidebar navigation">
    {#each nav as g}
      {#if g.path}
        <a class="item top" class:active={app.route === g.path} href={'#' + g.path} onclick={() => (app.navOpen = false)}>
          <span class="nic"><SectionIcon name={g.icon} size={20} /></span>
          <span class="nlbl">{g.label}</span>
        </a>
      {:else}
        <button class="item top" class:hasactive={activeGroup === g.label} aria-expanded={isOpen(g)} onclick={() => (open[g.label] = !isOpen(g))}>
          <span class="nic"><SectionIcon name={g.icon} size={20} /></span>
          <span class="nlbl">{g.label}</span>
          <span class="chev" class:rot={isOpen(g)}><Icon name="chevron" size={14} /></span>
        </button>
        {#if isOpen(g)}
          <div class="sub">
            {#each g.items ?? [] as it}
              <a class="item" class:active={app.route === it.path} href={'#' + it.path} onclick={() => (app.navOpen = false)}>{it.label}</a>
            {/each}
          </div>
        {/if}
      {/if}
    {/each}
  </nav>

  <div class="appear" role="radiogroup" aria-label="Appearance">
    {#each modes as [m, ic, label]}
      <button role="radio" aria-checked={theme.pref === m} class:on={theme.pref === m} title={label} onclick={() => setTheme(m)}><Icon name={ic} size={15} /><span>{label}</span></button>
    {/each}
  </div>
  <div class="appear" role="radiogroup" aria-label="Surface">
    {#each [true, false] as glass}
      <button role="radio" aria-checked={theme.glass === glass} class:on={theme.glass === glass} onclick={() => setGlass(glass)}>{glass ? 'Glass' : 'Classic'}</button>
    {/each}
  </div>
  <button class="signout" onclick={logout}><Icon name="logout" size={18} />Sign out</button>

  <div class="health card">
    <span class="dot" class:green={health.level === 'healthy'} class:amber={health.level === 'warning'} class:red={health.level === 'critical'}></span>
    <div class="hmeta">
      <button class="hbtn" title={health.sub} onclick={() => { app.navOpen = false; go(health.page || '/') }}>{health.level === 'healthy' ? 'System Healthy' : health.title}</button>
      <div class="v">v{app.rs?.version ?? app.status?.system.version ?? ''}{#if app.status?.update_installed} · <button class="upd" onclick={() => { app.navOpen = false; go('/system/update') }}>{app.status.update_installed} ready — reboot</button>{:else if app.status?.update_available} · <button class="upd" onclick={() => { app.navOpen = false; go('/system/update') }}>{app.status.update_available} available</button>{/if}</div>
    </div>
    <Icon name="chevron" size={14} />
  </div>
</aside>
{#if app.navOpen}<button class="scrim" aria-label="Close menu" onclick={() => (app.navOpen = false)}></button>{/if}

<style>
  aside {
    position: fixed; inset: 0 auto 0 0; width: var(--side-w);
    background: var(--bg-side);
    backdrop-filter: var(--material);
    border-right: 1px solid var(--border);
    display: flex; flex-direction: column; z-index: 30;
    overflow: hidden;
  }
  :global(:root[data-theme='dark']) aside::after {
    content: ''; position: absolute; left: -60px; right: -40px; bottom: -110px; height: 260px;
    background: radial-gradient(ellipse at 35% 92%, rgba(34, 211, 238, 0.20) 0%, rgba(14, 165, 233, 0.12) 42%, transparent 72%);
    pointer-events: none; z-index: 0;
  }
  :global(:root[data-theme='dark']) aside::before {
    content:''; position:absolute; inset:0 0 auto; height:204px; pointer-events:none;
    background:var(--dither,none) 0 0 / var(--grain-step,auto),radial-gradient(ellipse 94% 52% at 15% 45%, #00cfff20, transparent 97%);
  }
  aside > * { position: relative; z-index: 1; }
  .brand { display: flex; align-items: center; gap: 11px; padding: 20px 20px 6px; color: var(--text); }
  .brand:hover { color: var(--text); }
  .brand :global(.logo) { filter: var(--logo-glow); }
  .btxt { display: flex; flex-direction: column; line-height: 1.15; }
  .btxt b { font-size: 19px; font-weight: 700; letter-spacing: -0.02em; }
  .btxt small { font-size: 11px; color: var(--dim); font-weight: 500; margin-top: 2px; letter-spacing: 0.01em; }

  nav { flex: 1; overflow-y: auto; padding: 16px 12px 14px; display: flex; flex-direction: column; gap: 3px; }
  .item {
    display: flex; align-items: center; gap: 11px; padding: 8px 12px; border-radius: 11px;
    color: var(--muted); font-weight: 500; font-size: 13.5px;
    background: none; border: 1px solid transparent; width: 100%; text-align: left; cursor: pointer;
    transition: background .14s, color .14s, border-color .14s, box-shadow .14s;
  }
  .item:hover { color: var(--text); background: var(--card-2); }
  .item.top { color: var(--muted); }
  .item.top.hasactive { color: var(--text); }
  .item.top.active {
    background: var(--dither,none) 0 0 / var(--grain-step,auto), linear-gradient(90deg, rgba(34, 211, 238, 0.26) 0%, rgba(139, 92, 246, 0.18) 100%);
    border-color: rgba(103, 232, 249, 0.42);
    color: #ffffff; font-weight: 600;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08), 0 3px 13px -5px rgba(34, 211, 238, 0.36);
  }
  :global(:root[data-theme='light']) .item.top.active {
    background: linear-gradient(90deg, rgba(2, 132, 199, 0.14) 0%, rgba(14, 165, 233, 0.06) 100%);
    color: var(--accent-text);
    box-shadow: inset 3px 0 0 var(--accent);
  }
  .nic { width: 22px; height: 22px; display: inline-grid; place-items: center; flex: none; color: var(--dim); transition: color .14s; }
  .item:hover .nic, .item.hasactive .nic { color: var(--accent-text); }
  .item.top.active .nic { color: var(--cyan-text); }
  :global(:root[data-theme='light']) .item.top.active .nic { color: var(--accent-text); }
  .nic {--icon-detail:var(--accent-text); color:var(--muted)}
  :global(:root[data-theme='dark']) .nic {color:#b5caed; --icon-detail:#77d9f9}
  :global(:root[data-theme='dark']) .item:is(.active,.hasactive,:hover) .nic {color:white;--icon-detail:#64f2ff}
  .nlbl { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .chev { margin-left: auto; display: inline-flex; transition: transform .15s; color: var(--dim); }
  .chev.rot { transform: rotate(90deg); }
  .sub { display: flex; flex-direction: column; gap: 2px; margin: 2px 0 6px 21px; padding-left: 12px; border-left: 1px solid var(--border); }
  .sub .item { padding: 6.5px 11px; font-size: 13px; border-radius: 9px; }
  .sub .item.active {
    color: var(--accent-text); background: var(--accent-soft); border-color: var(--accent-line); font-weight: 600;
  }

  .health { margin: 10px 14px 16px; padding: 12px 14px; display: flex; gap: 11px; align-items: center; border-radius: 13px; transition: border-color .14s; }
  .health:hover { background: var(--card-fill) padding-box, var(--card-edge-hover) border-box; }
  .health > :global(svg) { color: var(--dim); flex: none; }
  .hmeta { min-width: 0; flex: 1; }
  .hbtn { border: 0; background: none; padding: 0; font: inherit; font-weight: 600; font-size: 13px; color: var(--text); cursor: pointer; text-align: left; max-width: 100%; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: block; }
  .hbtn:hover { color: var(--accent-text); }
  .health .v { font-size: 11.5px; color: var(--dim); }
  .upd { border: 0; background: none; padding: 0; font: inherit; color: var(--accent-text); cursor: pointer; }
  .scrim { display: none; }
  .signout { display: none; align-items: center; gap: 12px; margin: 0 12px; padding: 9px 12px; border-radius: 10px; background: none; border: 0; color: var(--muted); font-weight: 500; cursor: pointer; text-align: left; }
  .signout:hover { color: var(--text); background: var(--card-2); }
  .appear { display: none; gap: 2px; margin: 8px 14px 0; padding: 3px; border-radius: 9px; background: var(--card-2); border: 1px solid var(--border); }
  .appear button { flex: 1; display: inline-flex; align-items: center; justify-content: center; gap: 5px; height: 28px; border: 0; border-radius: 6px; background: none; color: var(--muted); font-size: 12px; font-weight: 500; cursor: pointer; }
  .appear button:hover { color: var(--text); }
  .appear button.on { background: var(--card); color: var(--text); box-shadow: var(--shadow); }
  @media (max-width: 760px), (max-height: 520px) and (max-width: 1000px) { .signout, .appear { display: flex; } }
  @media (min-width: 1001px) { :global(html[data-layout='top']) aside { display: none; } }
  @media (max-width: 1000px) {
    aside { transform: translateX(-100%); transition: transform .2s ease; box-shadow: var(--shadow-lg); padding-top: env(safe-area-inset-top); padding-bottom: env(safe-area-inset-bottom); padding-left: env(safe-area-inset-left); }
    aside.open { transform: none; }
    .scrim { display: block; position: fixed; inset: 0; background: var(--overlay); z-index: 25; border: 0; }
  }
</style>
