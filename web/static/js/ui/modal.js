// Accessible confirmation & content modal (replaces all native window.confirm() calls).

import { esc } from '../core/format.js';
import { icon } from './icons.js';

let activeBackdrop = null;
let previousFocus = null;

function closeActiveModal() {
  if (activeBackdrop) {
    activeBackdrop.remove();
    activeBackdrop = null;
  }
  if (previousFocus && typeof previousFocus.focus === 'function') {
    previousFocus.focus();
  }
  previousFocus = null;
}

export function confirmModal({
  title = '确认操作',
  message = '',
  confirmText = '确认',
  cancelText = '取消',
  danger = false,
}) {
  return new Promise((resolve) => {
    closeActiveModal();
    previousFocus = document.activeElement;

    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.setAttribute('role', 'presentation');
    backdrop.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true" aria-labelledby="aigwModalTitle">
        <div class="modal-header">
          <h3 id="aigwModalTitle" class="modal-title">
            ${icon(danger ? 'alertCircle' : 'shieldCheck')}
            <span>${esc(title)}</span>
          </h3>
          <button type="button" class="btn btn-ghost btn-icon btn-sm" data-modal-close aria-label="关闭">
            ${icon('x')}
          </button>
        </div>
        <div class="modal-body">${esc(message)}</div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" data-modal-close>${esc(cancelText)}</button>
          <button type="button" class="btn ${danger ? 'btn-danger-solid' : 'btn-primary'}" data-modal-ok>${esc(confirmText)}</button>
        </div>
      </div>
    `;

    const finish = (val) => {
      document.removeEventListener('keydown', onKeyDown);
      closeActiveModal();
      resolve(val);
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        finish(false);
      }
    };

    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop || e.target.closest('[data-modal-close]')) {
        finish(false);
      } else if (e.target.closest('[data-modal-ok]')) {
        finish(true);
      }
    });

    document.addEventListener('keydown', onKeyDown);
    document.body.appendChild(backdrop);
    activeBackdrop = backdrop;

    const okBtn = backdrop.querySelector('[data-modal-ok]');
    if (okBtn) okBtn.focus();
  });
}

export function showContentModal({ title = '详情', bodyHTML = '', large = false }) {
  closeActiveModal();
  previousFocus = document.activeElement;

  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.innerHTML = `
    <div class="modal-dialog ${large ? 'modal-lg' : ''}" role="dialog" aria-modal="true" aria-labelledby="aigwModalTitle">
      <div class="modal-header">
        <h3 id="aigwModalTitle" class="modal-title">${esc(title)}</h3>
        <button type="button" class="btn btn-ghost btn-icon btn-sm" data-modal-close aria-label="关闭">
          ${icon('x')}
        </button>
      </div>
      <div class="modal-body">${bodyHTML}</div>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" data-modal-close>关闭</button>
      </div>
    </div>
  `;

  const onKeyDown = (e) => {
    if (e.key === 'Escape') {
      document.removeEventListener('keydown', onKeyDown);
      closeActiveModal();
    }
  };

  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop || e.target.closest('[data-modal-close]')) {
      document.removeEventListener('keydown', onKeyDown);
      closeActiveModal();
    }
  });

  document.addEventListener('keydown', onKeyDown);
  document.body.appendChild(backdrop);
  activeBackdrop = backdrop;
  const closeBtn = backdrop.querySelector('[data-modal-close]');
  if (closeBtn) closeBtn.focus();
}
