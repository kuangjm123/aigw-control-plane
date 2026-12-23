// Keyboard-driven Command Palette (Ctrl+K / Cmd+K) for fast navigation and actions.

import { esc } from '../core/format.js';
import { getAccessibleTabs } from '../core/router.js';
import { state } from '../core/store.js';
import { icon } from './icons.js';

let backdropEl = null;
let selectedIndex = 0;
let currentItems = [];

export function initCommandPalette({ onNavigate, onToggleTheme, onRefresh, onCopyBase }) {
  function buildItems(query) {
    const q = String(query || '').trim().toLowerCase();
    const tabs = getAccessibleTabs().map((t) => ({
      id: 'tab:' + t.id,
      title: t.label,
      meta: t.group,
      iconName: t.icon,
      run: () => onNavigate(t.id),
    }));
    const actions = [
      {
        id: 'act:theme',
        title: state.theme === 'dark' ? '切换到浅色主题 (Daylight)' : '切换到深色主题 (Obsidian)',
        meta: '外观',
        iconName: state.theme === 'dark' ? 'sun' : 'moon',
        run: onToggleTheme,
      },
      {
        id: 'act:refresh',
        title: '刷新当前页面与基础数据',
        meta: '操作',
        iconName: 'refresh',
        run: onRefresh,
      },
      {
        id: 'act:copyBase',
        title: '复制数据面 API 地址 (' + state.dataPlaneBase + ')',
        meta: '快捷复制',
        iconName: 'copy',
        run: onCopyBase,
      },
    ];
    const all = [...tabs, ...actions];
    if (!q) return all;
    return all.filter(
      (item) => item.title.toLowerCase().includes(q) || item.meta.toLowerCase().includes(q) || item.id.toLowerCase().includes(q)
    );
  }

  function close() {
    if (backdropEl) {
      backdropEl.remove();
      backdropEl = null;
    }
  }

  function renderList(listEl) {
    if (currentItems.length === 0) {
      listEl.innerHTML = `<div class="empty-state"><div class="empty-state-desc">没有匹配的页面或命令</div></div>`;
      return;
    }
    if (selectedIndex >= currentItems.length) selectedIndex = 0;
    if (selectedIndex < 0) selectedIndex = currentItems.length - 1;
    listEl.innerHTML = currentItems
      .map(
        (item, idx) => `
        <button type="button" class="cmdk-item ${idx === selectedIndex ? 'active' : ''}" data-cmdk-idx="${idx}">
          <span class="cmdk-item-left">${icon(item.iconName)}<span>${esc(item.title)}</span></span>
          <span class="cmdk-item-meta">${esc(item.meta)}</span>
        </button>
      `
      )
      .join('');
  }

  function open() {
    if (!state.me) return;
    close();
    selectedIndex = 0;
    currentItems = buildItems('');

    const el = document.createElement('div');
    el.className = 'modal-backdrop';
    el.innerHTML = `
      <div class="cmdk-dialog" role="dialog" aria-modal="true" aria-label="快速跳转与命令面板">
        <div class="cmdk-input-wrap">
          ${icon('search')}
          <input id="cmdkInput" type="search" placeholder="搜索页面或快捷操作（如：密钥、Playground、主题）..." autocomplete="off" />
          <kbd>ESC</kbd>
        </div>
        <div id="cmdkList" class="cmdk-list"></div>
      </div>
    `;

    const inputEl = el.querySelector('#cmdkInput');
    const listEl = el.querySelector('#cmdkList');
    renderList(listEl);

    inputEl.addEventListener('input', () => {
      selectedIndex = 0;
      currentItems = buildItems(inputEl.value);
      renderList(listEl);
    });

    inputEl.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        selectedIndex++;
        renderList(listEl);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        selectedIndex--;
        renderList(listEl);
      } else if (e.key === 'Enter' && currentItems[selectedIndex]) {
        e.preventDefault();
        const chosen = currentItems[selectedIndex];
        close();
        chosen.run();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        close();
      }
    });

    el.addEventListener('click', (e) => {
      if (e.target === el) {
        close();
        return;
      }
      const btn = e.target.closest('[data-cmdk-idx]');
      if (btn) {
        const idx = Number(btn.dataset.cmdkIdx);
        const chosen = currentItems[idx];
        close();
        if (chosen) chosen.run();
      }
    });

    document.body.appendChild(el);
    backdropEl = el;
    inputEl.focus();
  }

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if (!state.me) return;
      e.preventDefault();
      if (backdropEl) close();
      else open();
    }
  });

  return { open, close };
}
