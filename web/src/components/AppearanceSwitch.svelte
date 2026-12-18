<script lang="ts">
  // Light, dark or following the system, for pages shown before signing in
  // (the account menu holds the same choice afterwards).
  import Icon from './Icon.svelte'
  import { theme, setTheme, type ThemePref } from '../lib/theme.svelte'

  const modes: [ThemePref, string, string][] = [['light', 'sun', 'Light'], ['dark', 'moon', 'Dark'], ['system', 'monitor', 'System']]
</script>

<div class="appear" role="radiogroup" aria-label="Appearance">
  {#each modes as [m, ic, label]}
    <button type="button" role="radio" aria-checked={theme.pref === m} class:on={theme.pref === m} title={label} onclick={() => setTheme(m)}><Icon name={ic} size={14} /><span>{label}</span></button>
  {/each}
</div>

<style>
  .appear { display: inline-flex; gap: 2px; padding: 3px; border-radius: 9px; background: var(--card-2); border: 1px solid var(--border); }
  button { display: inline-flex; align-items: center; justify-content: center; gap: 5px; height: 26px; padding: 0 10px; border: 0; border-radius: 6px; background: none; color: var(--muted); font: inherit; font-size: 12px; font-weight: 500; cursor: pointer; }
  button:hover { color: var(--text); }
  button.on { background: var(--card); color: var(--text); box-shadow: var(--shadow); }
</style>
