<script lang="ts">
  let { tabs, active = $bindable() }: { tabs: { id: string; label: string; count?: number }[]; active: string } = $props()

  function onKey(e: KeyboardEvent, i: number) {
    let next = -1
    if (e.key === 'ArrowRight') next = (i + 1) % tabs.length
    else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = tabs.length - 1
    if (next < 0) return
    e.preventDefault()
    active = tabs[next].id
    const parent = (e.currentTarget as HTMLElement).parentElement
    parent?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus()
  }
</script>

<div class="tabs" role="tablist">
  {#each tabs as t, i}
    <button type="button" role="tab" tabindex={active === t.id ? 0 : -1} aria-selected={active === t.id} class:on={active === t.id} onclick={() => (active = t.id)} onkeydown={(e) => onKey(e, i)}>
      {t.label}{#if t.count !== undefined}<span class="n">{t.count}</span>{/if}
    </button>
  {/each}
</div>

<style>
  /* The bar at the bottom of a phone, in small: one rounded pane, and the
     open tab marked the way that bar marks the open page. */
  .tabs {
    display: flex; gap: 2px; width: fit-content; max-width: 100%; margin-bottom: 18px; padding: 4px; overflow-x: auto; scrollbar-width: none;
    background: var(--bar-glass); border: 1px solid var(--bar-rim); border-radius: 14px; box-shadow: 0 6px 16px -10px var(--tab-shade, rgba(15, 23, 42, 0.3));
  }
  :global([data-theme="dark"]) .tabs { --tab-shade: rgba(0, 4, 16, 0.8); }
  button {
    display: inline-flex; flex: none; gap: 8px; align-items: center; justify-content: center; min-height: 34px; padding: 0 14px;
    background: none; border: 1px solid transparent; border-radius: 9px; /* 14, less the edge and the padding */
    color: var(--muted); font-weight: 500; white-space: nowrap; cursor: pointer;
  }
  button:hover { color: var(--text); }
  button.on { color: var(--accent-text); border-color: var(--accent-line); background: linear-gradient(145deg, #ffffff22, transparent 62%), var(--accent-soft); }
  button:focus-visible { outline-offset: -2px; }
  .n { font-size: 11.5px; background: var(--card-2); border-radius: 999px; padding: 1px 7px; color: var(--muted); }
  .on .n { background: var(--accent-soft); color: var(--accent-text); }
  @media (max-width: 640px) {
    /* As wide as the cards, unless there are more tabs than fit. */
    .tabs { width: auto; }
    button { flex: 1 0 auto; min-height: 38px; }
  }
</style>
