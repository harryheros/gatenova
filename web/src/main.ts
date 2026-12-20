import './app.css'
import { mount } from 'svelte'
import App from './App.svelte'
import { initTheme } from './lib/theme.svelte'
import { initGlow } from './lib/glow'

initTheme()
initGlow()

mount(App, { target: document.getElementById('app')! })
