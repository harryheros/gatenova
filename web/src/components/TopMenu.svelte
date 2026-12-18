<script lang="ts">
  // The menu across the top (Appearance › Top bar): one button per group,
  // each opening its pages below it. Built from the same list as the side
  // menu, so a new page shows up in both.
  import { tick, untrack } from 'svelte'
  import { app } from '../lib/store.svelte'
  import { nav, type Group } from '../lib/nav'
  import Icon from './Icon.svelte'

  let open = $state<string | null>(null)
  let root: HTMLElement
  const activeGroup = $derived(nav.find(g => g.path === app.route || g.items?.some(i => i.path === app.route))?.label)
  // A new page closes the menu; if a keyboard user chose the page from it,
  // focus goes back to the group's button rather than to the top of the
  // document.
  $effect(() => {
    app.route
    untrack(() => {
      const g = open
      const inside = !!g && !!root?.querySelector('.drop')?.contains(document.activeElement)
      open = null
      if (inside) tick().then(() => tops().find(b => b.dataset.group === g)?.focus())
    })
  })

  const tops = () => [...root.querySelectorAll<HTMLElement>('.tm')]
  const links = (g: string) => [...root.querySelectorAll<HTMLElement>(`[data-menu="${g}"] a`)]

  async function show(g: Group, focus?: 'first' | 'last') {
    open = g.label
    if (!focus) return
    await tick()
    const ls = links(g.label)
    ls[focus === 'first' ? 0 : ls.length - 1]?.focus()
  }
  function close(refocus: boolean) {
    const g = open
    open = null
    if (refocus && g) tops().find(b => b.dataset.group === g)?.focus()
  }
  // Left and right move between groups; a menu that was open follows.
  function step(from: number, by: number, focusIn: boolean) {
    const t = tops()
    const el = t[(from + by + t.length) % t.length]
    el.focus()
    const g = nav.find(x => x.label === el.dataset.group)!
    if (open || focusIn) {
      if (g.items) show(g, focusIn ? 'first' : undefined)
      else open = null
    }
  }
  function topKey(e: KeyboardEvent, g: Group, i: number) {
    const k = e.key
    if (k === 'ArrowRight' || k === 'ArrowLeft') { e.preventDefault(); step(i, k === 'ArrowRight' ? 1 : -1, false) }
    else if (g.items && (k === 'ArrowDown' || k === 'ArrowUp')) { e.preventDefault(); show(g, k === 'ArrowDown' ? 'first' : 'last') }
    else if (k === 'Escape' && open) { e.preventDefault(); close(true) }
  }
  function linkKey(e: KeyboardEvent, g: Group, i: number, gi: number) {
    const ls = links(g.label)
    const k = e.key
    if (k === 'ArrowDown' || k === 'ArrowUp') { e.preventDefault(); ls[(i + (k === 'ArrowDown' ? 1 : -1) + ls.length) % ls.length].focus() }
    else if (k === 'Home' || k === 'End') { e.preventDefault(); ls[k === 'Home' ? 0 : ls.length - 1].focus() }
    else if (k === 'Escape') { e.preventDefault(); close(true) }
    else if (k === 'ArrowRight' || k === 'ArrowLeft') { e.preventDefault(); step(gi, k === 'ArrowRight' ? 1 : -1, true) }
  }
  // Closes when focus or a click goes anywhere outside the menu.
  function focusOut(e: FocusEvent) {
    if (open && !root.contains(e.relatedTarget as Node | null)) open = null
  }
</script>

<svelte:window onclick={e => { if (open && !root.contains(e.target as Node)) open = null }} />

<nav class="tmenu" aria-label="Main" bind:this={root} onfocusout={focusOut}>
  <ul class="bar">
    {#each nav as g, gi}
      <li class="grp">
        {#if g.path}
          <a class="tm" class:active={app.route === g.path} data-group={g.label} href={'#' + g.path}
            aria-current={app.route === g.path ? 'page' : undefined} onkeydown={e => topKey(e, g, gi)}>{g.label}</a>
        {:else}
          <button class="tm" class:active={activeGroup === g.label} class:on={open === g.label} data-group={g.label}
            aria-expanded={open === g.label} aria-controls={'tm-' + gi}
            onclick={() => (open = open === g.label ? null : g.label)}
            onmouseenter={() => { if (open && open !== g.label) open = g.label }}
            onkeydown={e => topKey(e, g, gi)}>{g.label}<Icon name="chevronDown" size={13} stroke={2.2} /></button>
          {#if open === g.label}
            <ul class="drop card" id={'tm-' + gi} data-menu={g.label}>
              {#each g.items ?? [] as it, i}
                <li><a href={'#' + it.path} class:active={app.route === it.path} aria-current={app.route === it.path ? 'page' : undefined}
                  onclick={() => { if (it.path === app.route) close(true) }} onkeydown={e => linkKey(e, g, i, gi)}>{it.label}</a></li>
              {/each}
            </ul>
          {/if}
        {/if}
      </li>
    {/each}
  </ul>
</nav>

<style>
  .tmenu { min-width: 0; }
  .bar { display: flex; align-items: stretch; gap: 2px; list-style: none; margin: 0; padding: 0; height: 100%; }
  .grp { position: relative; display: flex; }
  .tm { position: relative; display: inline-flex; align-items: center; gap: 3px; height: 36px; padding: 0 9px; border: 0; border-radius: 8px;
    background: none; color: var(--muted); font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap; cursor: pointer; }
  .tm :global(svg) { color: var(--dim); transition: transform .15s; }
  .tm:hover, .tm.on { color: var(--text); background: var(--card-2); }
  .tm.on :global(svg) { transform: rotate(180deg); }
  .tm.active { color: var(--accent-text); font-weight: 600; }
  .tm.active::after { content: ''; position: absolute; left: 9px; right: 9px; bottom: -14px; height: 2px; border-radius: 2px; background: var(--accent); }
  .tm.active :global(svg) { color: var(--accent-text); }
  .tm:focus-visible, .drop a:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .drop { position: absolute; top: calc(100% + 12px); left: 0; min-width: 200px; margin: 0; padding: 6px; list-style: none; z-index: 40;
    box-shadow: var(--shadow-lg); animation: drop .12s ease-out; }
  .drop a { display: block; padding: 8px 12px; border-radius: 8px; color: var(--text); font-size: 14px; white-space: nowrap; }
  .drop a:hover { background: var(--card-2); color: var(--text); }
  .drop a.active { color: var(--accent-text); background: var(--accent-soft); font-weight: 600; }
  /* Narrow desktops: the arrows go, the menus still open. */
  @media (max-width: 1160px) { .tm :global(svg) { display: none; } .tm { padding: 0 8px; } }
  @keyframes drop { from { opacity: 0; transform: translateY(-4px); } }
  @media (prefers-reduced-motion: reduce) { .drop { animation: none; } .tm :global(svg) { transition: none; } }
</style>
