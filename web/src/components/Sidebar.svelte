<script lang="ts">
  import { app, logout, go } from '../lib/store.svelte'
  import Icon from './Icon.svelte'
  import Logo from './Logo.svelte'
  import { theme, setTheme, type ThemePref } from '../lib/theme.svelte'
  import { nav, type Group } from '../lib/nav'
  import { headline } from '../lib/health'

  const modes: [ThemePref, string, string][] = [['light', 'sun', 'Light'], ['dark', 'moon', 'Dark'], ['system', 'monitor', 'System']]

  let open = $state<Record<string, boolean>>({})
  const activeGroup = $derived(nav.find(g => g.path === app.route || g.items?.some(i => i.path === app.route))?.label)
  const isOpen = (g: Group) => open[g.label] ?? g.label === activeGroup

  // Gray until the first status arrives: nothing is called healthy before
  // it has been checked.
  const health = $derived(headline(app.status?.health))
</script>

<svelte:window onkeydown={(e) => { if (e.key === 'Escape' && app.navOpen) app.navOpen = false }} />
<aside class:open={app.navOpen}>
  <a class="brand" href="#/" onclick={() => (app.navOpen = false)}><Logo /><span>GateNova</span></a>
  <nav aria-label="Sidebar navigation">
    {#each nav as g}
      {#if g.path}
        <a class="item top" class:active={app.route === g.path} href={'#' + g.path} onclick={() => (app.navOpen = false)}><span class="tile {g.tint}"><Icon name={g.icon} size={15} /></span>{g.label}</a>
      {:else}
        <button class="item top" class:hasactive={activeGroup === g.label} aria-expanded={isOpen(g)} onclick={() => (open[g.label] = !isOpen(g))}>
          <span class="tile {g.tint}"><Icon name={g.icon} size={15} /></span>{g.label}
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
  <button class="signout" onclick={logout}><Icon name="logout" size={18} />Sign out</button>
  <div class="health card">
    <span class="dot" class:green={health.level === 'healthy'} class:amber={health.level === 'warning'} class:red={health.level === 'critical'}></span>
    <div>
      <button class="hbtn" title={health.sub} onclick={() => { app.navOpen = false; go(health.page || '/') }}>{health.level === 'healthy' ? 'System healthy' : health.title}</button>
      <div class="v">v{app.rs?.version ?? app.status?.system.version ?? ''}{#if app.status?.update_available} · <button class="upd" onclick={() => { app.navOpen = false; go('/system/update') }}>{app.status.update_available} available</button>{/if}</div>
    </div>
  </div>
</aside>
{#if app.navOpen}<button class="scrim" aria-label="Close menu" onclick={() => (app.navOpen = false)}></button>{/if}

<style>
  aside { position: fixed; inset: 0 auto 0 0; width: var(--side-w); background: var(--bg-side); backdrop-filter: var(--material); -webkit-backdrop-filter: var(--material); border-right: 1px solid var(--border); display: flex; flex-direction: column; z-index: 30; }
  .brand { display: flex; align-items: center; gap: 12px; padding: 22px 22px 20px; color: var(--text); font-size: 21px; font-weight: 650; letter-spacing: -0.01em; }
  .brand:hover { color: var(--text); }
  .brand :global(.logo) { filter: var(--logo-glow); }
  nav { flex: 1; overflow-y: auto; padding: 4px 12px 12px; display: flex; flex-direction: column; gap: 2px; }
  .item { display: flex; align-items: center; gap: 11px; padding: 7px 10px; border-radius: 10px; color: var(--muted); font-weight: 500; font-size: 14px; background: none; border: 0; width: 100%; text-align: left; cursor: pointer; transition: background .12s, color .12s; }
  .item:hover { color: var(--text); background: var(--card-2); }
  .item.top.active { background: var(--accent-grad); color: var(--on-accent); box-shadow: var(--glow-accent); }
  .item.top.active .tile { box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.4); }
  .item .tile { width: 26px; height: 26px; border-radius: 7px; }
  .item.top { color: var(--text); }
  .item.hasactive { color: var(--text); }
  .chev { margin-left: auto; display: inline-flex; transition: transform .15s; color: var(--dim); }
  .chev.rot { transform: rotate(90deg); }
  .sub { display: flex; flex-direction: column; gap: 1px; margin: 2px 0 6px 22px; padding-left: 12px; border-left: 1px solid var(--border); }
  .sub .item { padding: 7px 12px; font-size: 13.5px; }
  .sub .item.active { color: var(--accent-text); background: var(--accent-soft); font-weight: 600; }
  .health { margin: 12px 14px 16px; padding: 14px 16px; display: flex; gap: 12px; align-items: center; border-radius: 12px; transition: background .12s; }
  .health:hover { background: var(--card-fill) padding-box, var(--card-edge-hover) border-box; }
  .health > div { min-width: 0; }
  .hbtn { border: 0; background: none; padding: 0; font: inherit; font-weight: 600; font-size: 13.5px; color: var(--text); cursor: pointer; text-align: left; max-width: 100%; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: block; }
  .hbtn:hover { color: var(--accent-text); }
  .health .v { font-size: 12px; color: var(--dim); }
  .upd { border: 0; background: none; padding: 0; font: inherit; color: var(--accent-text); cursor: pointer; }
  .scrim { display: none; }
  .signout { display: none; align-items: center; gap: 12px; margin: 0 12px; padding: 9px 12px; border-radius: 10px; background: none; border: 0; color: var(--muted); font-weight: 500; cursor: pointer; text-align: left; }
  .signout:hover { color: var(--text); background: var(--card-2); }
  .appear { display: flex; gap: 2px; margin: 8px 14px 0; padding: 3px; border-radius: 9px; background: var(--card-2); border: 1px solid var(--border); }
  .appear button { flex: 1; display: inline-flex; align-items: center; justify-content: center; gap: 5px; height: 28px; border: 0; border-radius: 6px; background: none; color: var(--muted); font-size: 12px; font-weight: 500; cursor: pointer; }
  .appear button:hover { color: var(--text); }
  .appear button.on { background: var(--card); color: var(--text); box-shadow: var(--shadow); }
  /* The account menu holds these on wider screens; on a phone it is not
     shown, so the drawer keeps them. */
  .appear { display: none; }
  @media (max-width: 760px), (max-height: 520px) and (max-width: 1000px) { .signout, .appear { display: flex; } }
  @media (min-width: 1001px) { :global(html[data-layout='top']) aside { display: none; } }
  @media (max-width: 1000px) {
    aside { transform: translateX(-100%); transition: transform .2s ease; box-shadow: var(--shadow-lg); padding-top: env(safe-area-inset-top); padding-bottom: env(safe-area-inset-bottom); padding-left: env(safe-area-inset-left); }
    aside.open { transform: none; }
    .scrim { display: block; position: fixed; inset: 0; background: var(--overlay); z-index: 25; border: 0; }
  }
</style>
