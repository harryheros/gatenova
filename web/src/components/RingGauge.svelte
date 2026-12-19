<script lang="ts">
  let {
    pct = 0,
    value = '',
    label = '',
    sub = '',
    size = 78,
    stroke = 6,
    tone = 'cyan',
  }: {
    pct: number
    value: string
    label?: string
    sub?: string
    size?: number
    stroke?: number
    tone?: 'cyan' | 'green' | 'amber' | 'red' | 'violet'
  } = $props()

  const clamped = $derived(Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0)))
  const r = $derived((size - stroke) / 2)
  const c = $derived(2 * Math.PI * r)
  const offset = $derived(c * (1 - clamped / 100))
  const gid = $props.id()
</script>

<div class="rg" style="--sz:{size}px">
  <div class="ring-wrap">
    <svg width={size} height={size} viewBox="0 0 {size} {size}" aria-hidden="true">
      <defs>
        <linearGradient id="{gid}-g" x1="0" y1="0" x2="1" y2="1">
          {#if tone === 'green'}
            <stop offset="0%" stop-color="#34e38d" />
            <stop offset="100%" stop-color="#0ea5e9" />
          {:else if tone === 'amber'}
            <stop offset="0%" stop-color="#fbbf24" />
            <stop offset="100%" stop-color="#f97316" />
          {:else if tone === 'red'}
            <stop offset="0%" stop-color="#fb7185" />
            <stop offset="100%" stop-color="#e11d48" />
          {:else if tone === 'violet'}
            <stop offset="0%" stop-color="#c084fc" />
            <stop offset="100%" stop-color="#38bdf8" />
          {:else}
            <stop offset="0%" stop-color="#22d3ee" />
            <stop offset="100%" stop-color="#2563eb" />
          {/if}
        </linearGradient>
      </defs>
      <circle class="bg-track" cx={size / 2} cy={size / 2} {r} fill="none" stroke="var(--track)" stroke-width={stroke} />
      <circle
        cx={size / 2}
        cy={size / 2}
        {r}
        fill="none"
        stroke="url(#{gid}-g)"
        stroke-width={stroke}
        stroke-linecap="round"
        stroke-dasharray={c}
        stroke-dashoffset={offset}
        transform="rotate(-90 {size / 2} {size / 2})"
        class="arc"
      />
    </svg>
    <div class="val">
      <b>{value}</b>
      {#if sub}<small>{sub}</small>{/if}
    </div>
  </div>
  {#if label}<div class="lbl">{label}</div>{/if}
</div>

<style>
  .rg { display: flex; flex-direction: column; align-items: center; gap: 7px; min-width: 0; }
  .ring-wrap { position: relative; width: var(--sz); height: var(--sz); display: grid; place-items: center; }
  .arc { transition: stroke-dashoffset .55s ease; }
  :global(:root[data-theme='dark']) .bg-track { stroke: rgba(148, 197, 255, 0.20); }
  :global(:root[data-theme='dark']) svg { filter: drop-shadow(0 0 10px rgba(34, 211, 238, 0.40)); }
  .val { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; line-height: 1.1; }
  .val b { font-size: 16px; font-weight: 700; letter-spacing: -0.02em; color: var(--text); }
  .val small { font-size: 10px; color: var(--muted); margin-top: 2px; max-width: 84%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .lbl { font-size: 12px; font-weight: 500; color: var(--muted); text-align: center; white-space: nowrap; }
</style>
