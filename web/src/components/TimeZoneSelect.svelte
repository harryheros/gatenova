<script lang="ts">
  // Pick a time zone from a list grouped by region, with each zone's UTC
  // offset, or take the browser's own with one click. Browsers that cannot
  // list zones get a text field instead.
  import { browserZone, zoneGroups, timeIn, city } from '../lib/tz'

  let { value = $bindable(), id = 'tz', invalid = false, disabled = false }: { value: string; id?: string; invalid?: boolean; disabled?: boolean } = $props()
  const groups = $derived(zoneGroups(value))
  const listed = $derived(groups.length > 1)
  let now = $state(new Date())
  $effect(() => { const t = setInterval(() => (now = new Date()), 30_000); return () => clearInterval(t) })
</script>

{#if listed}
  <select {id} class="input" bind:value class:invalid {disabled}>
    {#each groups as g}
      {#if g.region}
        <optgroup label={g.region}>{#each g.zones as z}<option value={z.id}>{z.label}</option>{/each}</optgroup>
      {:else}
        {#each g.zones as z}<option value={z.id}>{z.label}</option>{/each}
      {/if}
    {/each}
  </select>
{:else}
  <input {id} class="input" bind:value class:invalid {disabled} placeholder="Europe/London" />
{/if}
<span class="hint">
  {#if value}Time there now: {timeIn(value, now)}.{/if}
  {#if browserZone && browserZone !== value && !disabled}
    <button type="button" class="link" onclick={() => (value = browserZone)}>Use {city(browserZone)}</button>
  {/if}
</span>

<style>
  .link { background: none; border: 0; padding: 0; color: var(--accent-text); font: inherit; cursor: pointer; }
  .link:hover { text-decoration: underline; }
</style>
