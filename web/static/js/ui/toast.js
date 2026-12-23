// Accessible Toast notifications & Clipboard helper.

import { icon } from './icons.js';

export function showToast(msg, type = 'ok') {
  const wrap = document.getElementById('toastWrap');
  if (!wrap) return;
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.setAttribute('role', type === 'err' ? 'alert' : 'status');

  const ic = type === 'err' ? 'alertCircle' : type === 'warn' ? 'alertCircle' : 'checkCircle';
  el.innerHTML = `<span class="toast-icon">${icon(ic)}</span><span></span>`;
  el.querySelector('span:last-child').textContent = String(msg || '');
  wrap.appendChild(el);

  setTimeout(() => {
    el.remove();
  }, 3600);
}

export async function copyText(text, label, triggerBtn) {
  try {
    await navigator.clipboard.writeText(String(text ?? ''));
    showToast('已复制 ' + (label || '内容'));
    if (triggerBtn && triggerBtn.tagName === 'BUTTON') {
      const prev = triggerBtn.innerHTML;
      triggerBtn.innerHTML = `${icon('check', 'icon-sm')} 已复制`;
      triggerBtn.disabled = true;
      setTimeout(() => {
        triggerBtn.innerHTML = prev;
        triggerBtn.disabled = false;
      }, 1400);
    }
  } catch {
    showToast('复制失败，请手动选中复制', 'err');
  }
}
