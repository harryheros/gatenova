<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, readOnly } from '../lib/store.svelte'
  import type { FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  let wans = $state(clone(app.rs!.candidate.wans))
  let errs = $state<FieldError[]>([])
  $effect(() => { app.rev; untrack(() => { wans = clone(app.rs!.candidate.wans) }) })
  async function save() {
    const w = clone(wans)
    errs = await saveCandidate(c => { c.wans.forEach((x, i) => { x.qos = { ...w[i].qos, download_mbps: Number(w[i].qos.download_mbps), upload_mbps: Number(w[i].qos.upload_mbps) } }) })
  }
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />Traffic Shaper</h1><p>Reduces latency under heavy load using CAKE traffic shaping.</p></div></div>
  <div class="callout"><Icon name="info" /><div>Run a speed test with QoS disabled, then enter about <b>90%</b> of the measured speeds. GateNova uses CAKE to share bandwidth fairly across devices without manual rules.</div></div>
  <div class="cards">
    {#each wans as w, i}
      <div class="card card-pad stack" class:off={!w.enabled}>
        <div class="row"><b class="grow">{w.name}</b><Toggle bind:checked={w.qos.enabled} ariaLabel={`Enable QoS on ${w.name}`} disabled={!w.enabled || readOnly()} /></div>
        <div class="grid2">
          <div class="field"><label for={'d' + i}>Download (Mbps)</label><input id={'d' + i} class="input" type="number" min="1" bind:value={w.qos.download_mbps} disabled={!w.enabled || !w.qos.enabled || readOnly()} class:invalid={fieldErr(errs, `wans[${i}].qos.download_mbps`)} /><span class="err">{fieldErr(errs, `wans[${i}].qos.download_mbps`)}</span></div>
          <div class="field"><label for={'u' + i}>Upload (Mbps)</label><input id={'u' + i} class="input" type="number" min="1" bind:value={w.qos.upload_mbps} disabled={!w.enabled || !w.qos.enabled || readOnly()} class:invalid={fieldErr(errs, `wans[${i}].qos.upload_mbps`)} /><span class="err">{fieldErr(errs, `wans[${i}].qos.upload_mbps`)}</span></div>
        </div>
      </div>
    {/each}
  </div>
  {#if !readOnly()}<div class="form-actions sp"><button class="btn primary" onclick={save}>Save</button></div>{/if}
</div>

<style>
  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(340px, 100%), 1fr)); gap: 18px; margin-top: 18px; }
  .off { opacity: .55; }
  .sp { margin-top: 16px; }
</style>
