// Accessible confirmation & content modal (replaces all native window.confirm() calls).

import { esc, formatBudgetUSDInput, formatSpendMicros, parseBudgetUSDToMicros } from '../core/format.js';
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

export function promptBudgetModal({
  keyID = '',
  displayName = '',
  currentLimitMicros = null,
  usedMicros = null,
}) {
  return new Promise((resolve) => {
    closeActiveModal();
    previousFocus = document.activeElement;

    const currentUSD = formatBudgetUSDInput(currentLimitMicros);
    const hasUsed = usedMicros !== null && usedMicros !== undefined;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.setAttribute('role', 'presentation');
    backdrop.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true" aria-labelledby="aigwModalTitle">
        <div class="modal-header">
          <h3 id="aigwModalTitle" class="modal-title">
            ${icon('shieldCheck')}
            <span>设置虚拟密钥终身金额上限</span>
          </h3>
          <button type="button" class="btn btn-ghost btn-icon btn-sm" data-modal-close aria-label="关闭">
            ${icon('x')}
          </button>
        </div>
        <div class="modal-body">
          <div class="mb-sm">
            <div>密钥：<code>${esc(keyID)}</code> ${displayName ? `<span>(${esc(displayName)})</span>` : ''}</div>
            ${
              hasUsed
                ? `<div class="muted mt-sm">当前累计已用：<strong class="num">${esc(formatSpendMicros(usedMicros))}</strong>（一次性终身累计，不按周期清零）</div>`
                : '<div class="muted mt-sm">一次性终身金额上限：花完即返回 429 停用，不按日/月重置。</div>'
            }
          </div>
          <div class="form-item mb-sm">
            <label for="modalBudgetUSD">终身金额上限（USD，留空或填 0 表示不限）</label>
            <input id="modalBudgetUSD" type="number" step="0.01" min="0" value="${esc(currentUSD)}" placeholder="例如 10 或 25.5，留空表示不限" />
          </div>
          <div class="row row-gap-sm mb-sm">
            <button type="button" class="btn btn-secondary btn-xs" data-budget-preset="5">$5</button>
            <button type="button" class="btn btn-secondary btn-xs" data-budget-preset="10">$10</button>
            <button type="button" class="btn btn-secondary btn-xs" data-budget-preset="25">$25</button>
            <button type="button" class="btn btn-secondary btn-xs" data-budget-preset="50">$50</button>
            <button type="button" class="btn btn-secondary btn-xs" data-budget-preset="100">$100</button>
            <button type="button" class="btn btn-ghost btn-xs" data-budget-preset="">取消上限</button>
          </div>
          <div id="modalBudgetErr" class="text-err hidden"></div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" data-modal-close>取消</button>
          <button type="button" class="btn btn-primary" data-modal-ok>保存额度</button>
        </div>
      </div>
    `;

    const inputEl = backdrop.querySelector('#modalBudgetUSD');
    const errEl = backdrop.querySelector('#modalBudgetErr');

    const finish = (res) => {
      document.removeEventListener('keydown', onKeyDown);
      closeActiveModal();
      resolve(res);
    };

    const trySubmit = () => {
      const parsed = parseBudgetUSDToMicros(inputEl.value, { allowZeroClear: true });
      if (!parsed.ok) {
        errEl.textContent = parsed.error;
        errEl.classList.remove('hidden');
        return;
      }
      finish({ confirmed: true, micros: parsed.micros });
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        finish({ confirmed: false });
      } else if (e.key === 'Enter' && document.activeElement === inputEl) {
        e.preventDefault();
        trySubmit();
      }
    };

    backdrop.addEventListener('click', (e) => {
      const presetBtn = e.target.closest('[data-budget-preset]');
      if (presetBtn) {
        inputEl.value = presetBtn.dataset.budgetPreset;
        errEl.classList.add('hidden');
        inputEl.focus();
        return;
      }
      if (e.target === backdrop || e.target.closest('[data-modal-close]')) {
        finish({ confirmed: false });
      } else if (e.target.closest('[data-modal-ok]')) {
        trySubmit();
      }
    });

    document.addEventListener('keydown', onKeyDown);
    document.body.appendChild(backdrop);
    activeBackdrop = backdrop;
    if (inputEl) {
      inputEl.focus();
      inputEl.select();
    }
  });
}
