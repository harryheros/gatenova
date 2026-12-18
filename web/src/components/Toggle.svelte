<script lang="ts">
  let { checked = $bindable(false), label = '', ariaLabel = '', disabled = false, onchange }: { checked?: boolean; label?: string; ariaLabel?: string; disabled?: boolean; onchange?: (v: boolean) => void } = $props()
</script>

<label class="tg" class:disabled>
  <input type="checkbox" role="switch" aria-label={label ? undefined : ariaLabel || undefined} bind:checked {disabled} onchange={() => onchange?.(checked)} />
  <span class="track"><span class="knob"></span></span>
  {#if label}<span class="txt">{label}</span>{/if}
</label>

<style>
  .tg { position: relative; display: inline-flex; align-items: center; gap: 10px; cursor: pointer; user-select: none; }
  .tg.disabled { opacity: .5; cursor: default; }
  input { position: absolute; opacity: 0; width: 0; height: 0; }
  .track { width: 36px; height: 20px; border-radius: 999px; background: var(--border-3); position: relative; transition: background .15s; flex: none; }
  .knob { position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: #fff; box-shadow: 0 1px 2px rgba(0,0,0,.25); transition: transform .15s, background .15s; }
  input:checked + .track { background: var(--accent); }
  input:checked + .track .knob { transform: translateX(16px); }
  input:focus-visible + .track { outline: 2px solid var(--accent); outline-offset: 2px; }
  .txt { font-size: 13.5px; }
</style>
