<script lang="ts">
  import { tick } from 'svelte'
  import { app, go } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import { pages, keywords } from '../lib/nav'
  import type { Device } from '../lib/types'
  import Icon from './Icon.svelte'
  import SectionIcon from './SectionIcon.svelte'

  // compact: a search button that opens the box over the bar (top menu
  // layout on narrower screens).
  let { compact = false }: { compact?: boolean } = $props()
  let q = $state('')
  let open = $state(false)
  let expanded = $state(false)
  let sel = $state(0)
  let input = $state<HTMLInputElement>()
  let devices = $state<Device[]>([])
  let loaded = 0
  const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)

  type Hit = { kind: 'page' | 'device'; label: string; detail: string; run: () => void }
  const hits = $derived.by((): Hit[] => {
    const t = q.trim().toLowerCase()
    if (!t) return []
    const pg = pages
      .filter(p => `${p.label} ${p.group} ${keywords[p.path] ?? ''}`.toLowerCase().includes(t))
      .slice(0, 7)
      .map(p => ({ kind: 'page' as const, label: p.label, detail: p.group, run: () => go(p.path) }))
    const dv = devices
      .filter(d => [d.hostname, d.ip, d.mac, ...(d.ipv6 ?? [])].some(v => v?.toLowerCase().includes(t)))
      .slice(0, 5)
      .map(d => ({ kind: 'device' as const, label: d.hostname || d.ip || d.ipv6?.[0] || d.mac, detail: d.hostname ? (d.ip || d.ipv6?.[0] || '') : d.mac,
        run: () => { app.deviceQuery = d.hostname || d.ip || d.mac; go('/status/devices') } }))
    return [...pg, ...dv]
  })

  async function load() {
    if (Date.now() - loaded < 30_000) return
    loaded = Date.now()
    try { devices = await get<Device[]>('/v1/devices') } catch { /* pages still work */ }
  }
  function pick(h: Hit) { h.run(); q = ''; open = false; expanded = false; input?.blur() }
  async function expand() { expanded = true; await tick(); input?.focus() }
  function key(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') { sel = Math.min(sel + 1, hits.length - 1); e.preventDefault() }
    else if (e.key === 'ArrowUp') { sel = Math.max(sel - 1, 0); e.preventDefault() }
    else if (e.key === 'Enter' && hits[sel]) pick(hits[sel])
    else if (e.key === 'Escape') { q = ''; input?.blur(); expanded = false }
  }
  function globalKey(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); if (compact) expand(); else input?.focus() }
  }
  $effect(() => { q; sel = 0 })
</script>

<svelte:window onkeydown={globalKey} />

{#if compact && !expanded}
  <button class="btn ghost icon sbtn" aria-label="Search pages and devices ({mac ? '⌘' : 'Ctrl'} K)" title="Search ({mac ? '⌘' : 'Ctrl'} K)" onclick={expand}><Icon name="search" size={19} /></button>
{:else}
<div class="search" class:open={open && q.trim() !== ''} class:float={compact}>
  <Icon name="search" size={16} />
  <input bind:this={input} bind:value={q} placeholder="Search pages and devices" aria-label="Search pages and devices"
    role="combobox" aria-expanded={open && hits.length > 0} aria-controls="search-hits" aria-autocomplete="list"
    onfocus={() => { open = true; load() }} onblur={() => setTimeout(() => { open = false; if (!q) expanded = false }, 150)} onkeydown={key} />
  {#if !q}<kbd>{mac ? '⌘' : 'Ctrl'} K</kbd>{/if}
  {#if open && q.trim()}
    <ul class="hits card" id="search-hits" role="listbox">
      {#each hits as h, i}
        <li role="option" aria-selected={i === sel}>
          <button class:sel={i === sel} onmousedown={(e) => { e.preventDefault(); pick(h) }} onmouseenter={() => (sel = i)}>
            {#if h.kind === 'page'}<Icon name="chevron" size={14} />{:else}<SectionIcon name="devices" size={15} />{/if}<span class="l">{h.label}</span><span class="d">{h.detail}</span>
          </button>
        </li>
      {:else}
        <li class="none">Nothing found</li>
      {/each}
    </ul>
  {/if}
</div>
{/if}

<style>
  .search { position: relative; display: flex; align-items: center; gap: 8px; width: 100%; height: 36px; padding: 0 10px 0 12px; border: 1px solid var(--border); border-radius: 10px; background: var(--field); color: var(--dim); }
  .search:focus-within { border-color: var(--accent-line); box-shadow: 0 0 0 3px var(--accent-soft); }
  input { flex: 1; min-width: 0; border: 0; outline: 0; background: none; color: var(--text); font: inherit; font-size: 13.5px; }
  kbd { font: 11px var(--font); color: var(--dim); border: 1px solid var(--border-2); border-radius: 5px; padding: 1px 5px; white-space: nowrap; }
  .float { position: absolute; right: 0; top: 50%; transform: translateY(-50%); width: 320px; z-index: 41; box-shadow: var(--shadow-lg); }
  .float .hits { left: auto; right: -1px; }
  .hits { position: absolute; left: 0; top: calc(100% + 6px); width: min(340px, calc(100vw - 24px)); margin: 0; padding: 6px; list-style: none; z-index: 40; max-height: 420px; overflow-y: auto; box-shadow: var(--shadow-lg); }
  .hits button { display: flex; align-items: center; gap: 10px; width: 100%; padding: 8px 10px; border: 0; border-radius: 8px; background: none; color: var(--text); cursor: pointer; text-align: left; font-size: 13.5px; }
  .hits button :global(svg) { color: var(--dim); flex: none; }
  .hits button.sel { background: var(--accent-soft); }
  .l { font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .d { margin-left: auto; color: var(--dim); font-size: 12px; white-space: nowrap; }
  .none { padding: 10px 12px; color: var(--dim); font-size: 13px; }
  @media (pointer: coarse) { input { font-size: 16px; } }
</style>
