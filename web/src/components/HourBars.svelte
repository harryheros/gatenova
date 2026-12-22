<script lang="ts">
  // Today's blocked packets by hour, midnight to now. The last value is
  // the current hour where the firewall is, which may not be the
  // browser's.
  let { values }: { values: number[] } = $props()

  const hh = (h: number) => String(h).padStart(2, '0') + ':00'
  const now = $derived(Math.max(0, values.length - 1))
  const max = $derived(Math.max(1, ...values))
  const total = $derived(values.reduce((a, b) => a + b, 0))
  const peak = $derived(values.reduce((b, v, i) => (v > values[b] ? i : b), 0))
  let picked = $state<number | null>(null)
  const shown = $derived(picked ?? peak)

  // Blocked packets are counted to the minute; a bar never rounds a
  // nonzero hour away.
  const height = (v: number) => (v === 0 ? 0 : Math.max(4, (v / max) * 100))
</script>

<div class="hours">
  <div class="hh">
    <span>Blocked by hour</span>
    {#if total > 0}
      <span class="ro">{picked === null ? 'Busiest ' : ''}{hh(shown)} · {values[shown].toLocaleString()}</span>
    {/if}
  </div>
  <!-- The table below is the same data for screen readers. -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="bars" aria-hidden="true" onpointerleave={() => (picked = null)}>
    {#each Array(24) as _, h}
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <span class="col" class:later={h > now} class:on={picked === h}
        onpointerenter={() => { if (h <= now) picked = h }}
        onpointerdown={() => { if (h <= now) picked = h }}>
        {#if h <= now && values[h] > 0}<i style:height="{height(values[h])}%"></i>{/if}
      </span>
    {/each}
  </div>
  <div class="axis" aria-hidden="true"><span>00</span><span>06</span><span>12</span><span>18</span><span>24</span></div>
  <table class="sr">
    <caption>Blocked packets today, by hour</caption>
    <tbody>{#each values as v, h}<tr><th>{hh(h)}</th><td>{v}</td></tr>{/each}</tbody>
  </table>
</div>

<style>
  .hours { display: flex; flex-direction: column; gap: 6px; }
  .hh { display: flex; justify-content: space-between; align-items: baseline; gap: 10px; font-size: 12px; color: var(--muted); }
  .ro { color: var(--text); font-variant-numeric: tabular-nums; white-space: nowrap; }
  .bars {
    display: grid; grid-template-columns: repeat(24, minmax(0, 1fr)); align-items: end;
    height: 44px; border-bottom: 1px solid var(--border); touch-action: pan-y;
  }
  .col { height: 100%; display: flex; align-items: flex-end; padding: 0 1px; }
  .col i {
    display: block; width: 100%; border-radius: 2px 2px 0 0;
    background: var(--accent); opacity: 0.78; transition: opacity 0.12s;
  }
  .col.on i, .col:hover i { opacity: 1; }
  .axis { display: flex; justify-content: space-between; font-size: 10.5px; color: var(--dim); font-variant-numeric: tabular-nums; }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
</style>
