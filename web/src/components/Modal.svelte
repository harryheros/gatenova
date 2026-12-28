<script lang="ts">
  import type { Snippet } from 'svelte'
  import Icon from './Icon.svelte'
  let { title, onclose, children, footer, wide = false }: { title: string; onclose: () => void; children: Snippet; footer?: Snippet; wide?: boolean } = $props()

  const titleId = $props.id()
  let el = $state<HTMLElement>()
  let backdrop = $state<HTMLElement>()

  $effect(() => {
    const prev = document.activeElement as HTMLElement | null
    const prevOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const coarse = typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches
    const first = coarse ? el : (el?.querySelector<HTMLElement>('input, select, textarea, button:not([aria-label="Close"])') ?? el)
    first?.focus({ preventScroll: true })
    const vv = typeof window !== 'undefined' ? window.visualViewport : null
    const syncViewport = () => {
      if (!backdrop || !vv) return
      if (vv.scale > 1.01) {
        backdrop.style.top = ''
        backdrop.style.bottom = ''
        backdrop.style.height = ''
        return
      }
      if (Math.abs(vv.height - window.innerHeight) > 2 || vv.offsetTop > 0) {
        backdrop.style.top = `${vv.offsetTop}px`
        backdrop.style.bottom = 'auto'
        backdrop.style.height = `${vv.height}px`
      } else {
        backdrop.style.top = ''
        backdrop.style.bottom = ''
        backdrop.style.height = ''
      }
    }
    syncViewport()
    vv?.addEventListener('resize', syncViewport)
    vv?.addEventListener('scroll', syncViewport)
    return () => {
      vv?.removeEventListener('resize', syncViewport)
      vv?.removeEventListener('scroll', syncViewport)
      document.body.style.overflow = prevOverflow
      prev?.focus?.()
    }
  })

  function key(e: KeyboardEvent) {
    // A conflict dialog can be above an editor. Escape closes only the top one.
    const dialogs = document.querySelectorAll('.modal[role="dialog"]')
    if (dialogs[dialogs.length - 1] !== el) return
    if (e.key === 'Escape') { onclose(); return }
    if (e.key !== 'Tab' || !el) return
    const focusable = [...el.querySelectorAll<HTMLElement>('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])')]
    if (!focusable.length) return
    const first = focusable[0], last = focusable[focusable.length - 1]
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
  }
</script>

<svelte:window onkeydown={key} />
<div class="backdrop" bind:this={backdrop} role="presentation" onclick={(e) => e.target === e.currentTarget && onclose()}>
  <div class="modal card" class:wide bind:this={el} tabindex="-1" role="dialog" aria-modal="true" aria-labelledby={titleId}>
    <header>
      <h2 id={titleId}>{title}</h2>
      <button type="button" class="btn icon close" onclick={onclose} aria-label="Close"><Icon name="x" size={17} /></button>
    </header>
    <div class="body">{@render children()}</div>
    {#if footer}<footer>{@render footer()}</footer>{/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed; inset: 0; background: var(--overlay); backdrop-filter: blur(6px);
    display: flex; align-items: center; justify-content: center; z-index: 50; overflow: hidden; overscroll-behavior: contain;
    padding: max(20px, env(safe-area-inset-top)) max(20px, env(safe-area-inset-right)) max(20px, env(safe-area-inset-bottom)) max(20px, env(safe-area-inset-left));
    animation: fade .12s ease-out;
  }
  .modal { box-shadow: var(--shadow-lg); width: min(560px, 100%); max-height: 100%; min-height: 0; display: flex; flex-direction: column; overflow: hidden; animation: pop .14s ease-out; outline: none; }
  .modal.wide { width: min(780px, 100%); }
  header { flex: none; display: flex; align-items: center; padding: 18px 20px 6px 22px; }
  h2 { margin: 0; font-size: 17px; font-weight: 600; flex: 1; min-width: 0; overflow-wrap: anywhere; }
  /* Closing is a control of its own: a small round button. */
  .close { flex: none; border-radius: 50%; color: var(--muted); box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.55), 0 1px 2px rgba(15, 23, 42, 0.06); }
  .close:hover:not(:disabled) { color: var(--text); }
  .body { flex: 1 1 auto; min-height: 0; padding: 12px 22px 18px; overflow-y: auto; -webkit-overflow-scrolling: touch; overscroll-behavior: contain; touch-action: pan-y; }
  footer { flex: none; display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; padding: 14px 22px; border-top: 1px solid var(--border); }
  @media (max-width: 640px), (max-height: 520px) and (max-width: 1000px) {
    .backdrop { padding: max(12px, env(safe-area-inset-top)) max(12px, env(safe-area-inset-right)) max(16px, env(safe-area-inset-bottom)) max(12px, env(safe-area-inset-left)); }
    header { padding: 14px 16px 6px 18px; }
    .body { padding: 10px 18px 16px; }
    footer { padding: 12px 18px; }
  }
  @keyframes fade { from { opacity: 0 } }
  @keyframes pop { from { transform: translateY(6px) scale(.985); opacity: 0 } }
  @media (prefers-reduced-motion: reduce) { .backdrop, .modal { animation: none; } }
</style>
