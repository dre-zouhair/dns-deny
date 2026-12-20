// Browser-only conveniences. Forms, validation, rendering and streams are Rust.
try {
  document.documentElement.dataset.theme = localStorage.getItem('theme') === 'light' ? 'light' : 'dark';
} catch (_) { document.documentElement.dataset.theme = 'dark'; }

function syncThemeControls() {
  const target = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  for (const control of document.querySelectorAll('[data-theme-toggle]')) {
    const label = `Switch to ${target} theme`;
    control.title = label;
    control.setAttribute('aria-label', label);
    const text = control.querySelector('span');
    if (text) text.textContent = target === 'light' ? 'Light mode' : 'Dark mode';
    else control.textContent = target === 'light' ? 'Light mode' : 'Dark mode';
  }
}
document.addEventListener('DOMContentLoaded', syncThemeControls);

const copyFeedbackState = new WeakMap();
const failedFetchElements = new WeakSet();

function isPassiveElement(el) {
  if (!(el instanceof Element)) return false;
  if (el.hasAttribute('data-query-stream')) return true;
  for (const attr of el.attributes) {
    if (attr.name === 'data-on-interval' || attr.name.startsWith('data-on-interval__')) {
      return true;
    }
  }
  return false;
}

async function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {}
  }
  const previousFocus = document.activeElement;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.setAttribute('aria-hidden', 'true');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  let ok = false;
  try {
    textarea.focus();
    textarea.select();
    textarea.setSelectionRange(0, textarea.value.length);
    ok = document.execCommand('copy');
  } catch (_) {
    ok = false;
  } finally {
    textarea.remove();
    if (previousFocus instanceof HTMLElement && previousFocus.isConnected) {
      previousFocus.focus({ preventScroll: true });
    }
  }
  return ok;
}

function showCopyFeedback(button, ok) {
  let state = copyFeedbackState.get(button);
  if (!state) {
    state = {
      title: button.title,
      hadTitle: button.hasAttribute('title'),
      text: button.textContent,
      timer: null,
    };
    copyFeedbackState.set(button, state);
  }
  if (state.timer !== null) clearTimeout(state.timer);
  button.title = ok ? 'Copied' : 'Copy unavailable — select the text to copy';
  if (ok) {
    button.dataset.copied = 'true';
    if (button.childElementCount === 0) button.textContent = 'Copied';
  }
  state.timer = setTimeout(() => {
    if (state.hadTitle) button.title = state.title;
    else button.removeAttribute('title');
    delete button.dataset.copied;
    if (button.childElementCount === 0) button.textContent = state.text;
    state.timer = null;
    copyFeedbackState.delete(button);
  }, 1500);
}

document.addEventListener('click', async event => {
  if (!(event.target instanceof Element)) return;
  const button = event.target.closest('[data-theme-toggle], [data-copy], [data-add-domain]');
  if (!button) return;
  if (button.hasAttribute('data-theme-toggle')) {
    const theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('theme', theme); } catch (_) {}
    syncThemeControls();
  } else if (button.hasAttribute('data-add-domain')) {
    const field = document.querySelector('#custom-app-form [name="wildcards"]');
    if (field) {
      const domain = (button.dataset.addDomain || '').trim();
      if (domain) {
        const values = field.value.split(',').map(value => value.trim()).filter(Boolean);
        if (!values.some(value => value.toLowerCase() === domain.toLowerCase())) {
          field.value = [...values, domain].join(', ');
        }
      }
      field.focus();
    }
  } else {
    const ok = await copyText(button.dataset.copy ?? '');
    showCopyFeedback(button, ok);
  }
});

document.addEventListener('datastar-fetch', event => {
  const type = event.detail?.type;
  const el = event.detail?.el instanceof Element
    ? event.detail.el
    : (event.target instanceof Element ? event.target : null);
  if (isPassiveElement(el)) return;
  const message = document.getElementById('ui-error');
  if (type === 'started') {
    if (el) failedFetchElements.delete(el);
    if (message) {
      message.hidden = true;
      message.textContent = '';
    }
  } else if (type === 'error' || type === 'retries-failed') {
    if (el) failedFetchElements.add(el);
    if (message) {
      message.hidden = false;
      message.textContent = 'The request could not be completed. Your unsaved form input is still here. Retry the action or reload the page.';
    }
  } else if (type === 'finished') {
    if (el && failedFetchElements.has(el)) {
      failedFetchElements.delete(el);
      return;
    }
    if (message) {
      message.hidden = true;
      message.textContent = '';
    }
  }
});
