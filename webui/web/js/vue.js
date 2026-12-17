// Vue's runtime-only build with htm: templates are tagged template literals
// turned into h() calls, so nothing compiles a template at runtime and the
// page needs no 'unsafe-eval'. Every string reaches the
// DOM as text, through Vue's own escaping: nothing here sets markup from a string.
import { createApp, h, reactive, ref, computed, watch, onMounted, onBeforeUnmount, onUnmounted, nextTick } from '/static/vendor/vue.runtime.esm-browser.prod.js';
import htm from '/static/vendor/htm.module.js';

export const html = htm.bind(h);
export { createApp, h, reactive, ref, computed, watch, onMounted, onBeforeUnmount, onUnmounted, nextTick };
