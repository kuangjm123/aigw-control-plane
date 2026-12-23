// Sub-module for Pricing tab: models.dev catalog status, sync, model browser & interactive cost simulator.

import { api } from '../core/api.js';
import { esc, formatNumber, formatSpendMicros, formatTimestamp } from '../core/format.js';
import { icon } from '../ui/icons.js';
import { showToast } from '../ui/toast.js';

function fmtUSD1M(v) {
  const n = Number(v || 0);
  if (n <= 0) return '-';
  return '$' + (n >= 10 ? n.toFixed(2) : n >= 1 ? n.toFixed(3).replace(/0+$/, '').replace(/\.$/, '') : n.toFixed(4).replace(/0+$/, '').replace(/\.$/, ''));
}

const SOURCE_LABELS = {
  remote_sync: ['在线同步 (models.dev)', 'ok'],
  disk_cache: ['本地磁盘缓存', 'info'],
  bundled_snapshot: ['内置离线快照', 'warn'],
  empty: ['未加载', 'err'],
};

export function createPricingCatalogController(rootEl) {
  let catalogModels = [];

  async function loadStatus() {
    const st = await api('GET', '/api/v1/pricing/catalog/status').catch(() => null);
    if (!st) return;
    const [label, cls] = SOURCE_LABELS[st.source] || [st.source || '-', 'neutral'];
    const badge = rootEl.querySelector('#catSourceBadge');
    badge.className = 'badge ' + cls;
    badge.textContent = label;
    rootEl.querySelector('#catProvCount').textContent = formatNumber(st.provider_count || 0);
    rootEl.querySelector('#catModelCount').textContent = formatNumber(st.model_count || 0);
    rootEl.querySelector('#catUpdatedAt').textContent = formatTimestamp(st.updated_at);
    const errEl = rootEl.querySelector('#catSyncErr');
    if (st.last_sync_error) {
      errEl.textContent = '最近同步告警：' + st.last_sync_error;
      errEl.classList.remove('hidden');
    } else {
      errEl.classList.add('hidden');
    }
  }

  async function loadCatalogModels(query = '') {
    const q = encodeURIComponent(query.trim());
    catalogModels = (await api('GET', `/api/v1/pricing/catalog/models?limit=150&q=${q}`).catch(() => [])) || [];
    const tbody = rootEl.querySelector('#tblCatalogModels');
    tbody.innerHTML =
      catalogModels
        .map((m) => {
          const p = m.price || {};
          const extras = [];
          if (p.tiers && p.tiers.length > 0) {
            extras.push(`<span class="badge info">阶梯 &gt;${formatNumber(p.tiers[0].above)}</span>`);
          }
          if (p.peak) {
            extras.push(`<span class="badge warn">峰谷 2× (${esc(p.peak)})</span>`);
          }
          if (p.cache_write_1h > 0) {
            extras.push(`<span class="badge neutral">1h写 ${fmtUSD1M(p.cache_write_1h)}</span>`);
          }
          return `<tr>
            <td><span class="badge neutral">${esc(m.provider)}</span></td>
            <td>
              <code>${esc(m.model_id)}</code>
              ${m.canonical_model_id ? `<div class="muted">${esc(m.canonical_model_id)}</div>` : ''}
            </td>
            <td class="num">${fmtUSD1M(p.input)}</td>
            <td class="num">${fmtUSD1M(p.output)}</td>
            <td class="num">${fmtUSD1M(p.cache_read)}</td>
            <td class="num">${fmtUSD1M(p.cache_write)}</td>
            <td><div class="cell-actions">${extras.join('') || '<span class="muted">标准全天</span>'}</div></td>
          </tr>`;
        })
        .join('') ||
      '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">未找到匹配的目录模型</div></div></td></tr>';
  }

  async function syncNow(btn) {
    if (btn) btn.disabled = true;
    try {
      const st = await api('POST', '/api/v1/pricing/catalog/sync', {});
      showToast(`同步成功：共 ${st.provider_count} 个提供方 / ${st.model_count} 个模型`);
      await loadStatus();
      await loadCatalogModels(rootEl.querySelector('#catModelSearch')?.value || '');
    } catch (err) {
      showToast('同步失败（已保留现有本地/内置快照）：' + err.message, 'err');
      await loadStatus();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function runSimulator() {
    const outEl = rootEl.querySelector('#simResultBox');
    try {
      const res = await api('POST', '/api/v1/pricing/resolve', {
        provider: rootEl.querySelector('#simProv').value.trim(),
        model: rootEl.querySelector('#simModel').value.trim(),
        served: rootEl.querySelector('#simServed').value.trim(),
        input: Number(rootEl.querySelector('#simIn').value || 0),
        output: Number(rootEl.querySelector('#simOut').value || 0),
        cache_read: Number(rootEl.querySelector('#simCR').value || 0),
        cache_write: Number(rootEl.querySelector('#simCW').value || 0),
        cache_write_1h: Number(rootEl.querySelector('#simCW1h').value || 0),
      });
      const t = res.tariff || {};
      const c = res.cost || {};
      if (!t.found) {
        outEl.innerHTML = '<div class="callout warn">未命中任何目录或自定义定价规则，请检查模型名或在「自定义覆盖」中配置单价。</div>';
        return;
      }
      const p = t.price || {};
      outEl.innerHTML = `<div class="connect-box highlight">
        <div class="connect-row">
          <div class="connect-meta">
            <strong>预计总费用：</strong>
            <span class="badge ok num">${esc(formatSpendMicros(c.cost_micros))} (${formatNumber(c.cost_micros)} micros)</span>
          </div>
          <div class="row row-gap-sm">
            <span class="badge info">来源: ${esc(t.source)}</span>
            ${t.matched_key ? `<code>${esc(t.matched_key)}</code>` : ''}
            ${c.tier_applied ? `<span class="badge warn">已触发阶梯 &gt;${formatNumber(c.tier_applied)}</span>` : ''}
            ${c.peak_applied ? '<span class="badge warn">峰谷 2×</span>' : ''}
            ${c.rate_window_scale && c.rate_window_scale !== 1 ? `<span class="badge info">时段 ${c.rate_window_scale}×</span>` : ''}
          </div>
        </div>
        <div class="connect-row">
          <span class="muted num">生效单价 (USD/1M)：Input ${fmtUSD1M(p.input)} · Output ${fmtUSD1M(p.output)} · CacheRead ${fmtUSD1M(p.cache_read)} · CacheWrite ${fmtUSD1M(p.cache_write)} · 1hWrite ${fmtUSD1M(p.cache_write_1h)}</span>
          <span class="muted num">渠道倍率: ${t.channel_rate || 1}×</span>
        </div>
      </div>`;
    } catch (err) {
      outEl.innerHTML = `<div class="callout err">${esc(err.message)}</div>`;
    }
  }

  return { loadStatus, loadCatalogModels, syncNow, runSimulator, icon };
}
