import './app.css'
import './glass.css'
import './refinement.css'
import './optical.css'
import { mount } from 'svelte'
import App from './App.svelte'
import { initTheme } from './lib/theme.svelte'
import { initGlow } from './lib/glow'
import { initOptical } from './lib/optical'

initTheme()
initGlow()
initOptical()

mount(App, { target: document.getElementById('app')! })
