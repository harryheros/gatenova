<script lang="ts">
  import { app } from '../lib/store.svelte'
  let { value = $bindable(), self = false, nets = true, id, invalid = false }: { value: string; self?: boolean; nets?: boolean; id?: string; invalid?: boolean } = $props()

  const c = $derived(app.rs!.candidate)
  const presets = $derived([
    'any', ...(self ? ['self'] : []),
    ...(nets ? c.lans.map(l => l.id + '-net') : []),
    ...(nets && c.wireguard.enabled ? ['wg-net'] : []),
    ...c.firewall.aliases.filter(a => a.type === 'hosts').map(a => 'alias:' + a.name),
  ])
  const isPreset = (v: string) => v === 'any' || v === 'self' || v.endsWith('-net') || v.startsWith('alias:')
  let custom = $state(false)
  let sel = $state('any')

  $effect(() => {
    if (isPreset(value)) {
      custom = false
      sel = value
    } else if (value !== '' || sel !== '__custom') {
      custom = true
      sel = '__custom'
    }
  })

  function label(v: string) {
    if (v === 'any') return 'Any'
    if (v === 'self') return 'This router'
    if (v === 'wg-net') return 'WireGuard network'
    if (v.endsWith('-net')) return (c.lans.find(l => l.id + '-net' === v)?.name ?? v) + ' network'
    if (v.startsWith('alias:')) return 'Alias: ' + v.slice(6)
    return v
  }
  function change() {
    if (sel === '__custom') { custom = true; if (presets.includes(value)) value = '' }
    else { custom = false; value = sel }
  }
</script>

<div class="ep">
  <select {id} class="input" class:invalid={!custom && invalid} bind:value={sel} onchange={change}>
    {#each presets as p}<option value={p}>{label(p)}</option>{/each}
    <option value="__custom">Address or network…</option>
  </select>
  {#if custom}<input class="input mono" class:invalid placeholder="192.168.1.50 or 10.0.0.0/8" bind:value />{/if}
</div>

<style>
  .ep { display: flex; flex-direction: column; gap: 8px; }
</style>
