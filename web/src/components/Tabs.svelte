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
  .tabs { display: flex; gap: 4px; border-bottom: 1px solid var(--border); margin-bottom: 18px; overflow-x: auto; }
  button { background: none; border: 0; padding: 10px 14px; color: var(--muted); font-weight: 500; cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -1px; white-space: nowrap; display: inline-flex; gap: 8px; align-items: center; }
  button:hover { color: var(--text); }
  button.on { color: var(--text); border-bottom-color: var(--accent); }
  .n { font-size: 11.5px; background: var(--card-2); border-radius: 999px; padding: 1px 7px; color: var(--muted); }
</style>
