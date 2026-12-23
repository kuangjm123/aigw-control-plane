// Model Pricing Management Tab (Admin).

import { api } from '../core/api.js';
import { esc, formatSpendMicros } from '../core/format.js';
import { icon } from '../ui/icons.js';
import { showToast } from '../ui/toast.js';

export function createPricingTab() {
  let rootEl = null;
  let rules = [];
  let search = '';

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('coins')}<span>模型计费单价管理</span></h3>
            <p class="panel-subtitle">使用整数 micros / 1K tokens 避免浮点精度误差（1 USD = 1,000,000 micros）。</p>
          </div>
        </div>
        <div class="form-grid">
          <div class="form-item"><label for="prVer">价格版本</label><input id="prVer" type="text" value="v1" /></div>
          <div class="form-item"><label for="prProv">Provider</label><input id="prProv" type="text" value="openai" placeholder="openai / anthropic / deepseek" /></div>
          <div class="form-item"><label for="prModel">上游模型 (* 为默认)</label><input id="prModel" type="text" value="gpt-4o" /></div>
          <div class="form-item"><label for="prCurr">币种 (ISO-4217)</label><input id="prCurr" type="text" value="USD" /></div>
          <div class="form-item"><label for="prIn">Input (micros / 1K)</label><input id="prIn" type="number" value="2500" /></div>
          <div class="form-item"><label for="prOut">Output (micros / 1K)</label><input id="prOut" type="number" value="10000" /></div>
          <div class="form-item"><label for="prCacheIn">Cache Read (micros / 1K)</label><input id="prCacheIn" type="number" value="1250" /></div>
          <div class="form-item"><label for="prReason">Reasoning (micros / 1K)</label><input id="prReason" type="number" value="0" /></div>
        </div>
        <button type="button" class="btn btn-primary" data-pricing-action="save">保存定价规则</button>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('layers')}<span>已生效定价表</span></h3>
          </div>
          <div class="search-box">
            ${icon('search', 'icon-sm')}
            <label for="pricingSearch" class="sr-only">搜索定价规则</label>
            <input id="pricingSearch" type="search" placeholder="筛选 Provider 或模型..." />
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>版本</th>
                <th>Provider</th>
                <th>模型</th>
                <th>币种</th>
                <th>Input / 1K</th>
                <th>Output / 1K</th>
                <th>CacheRead / 1K</th>
                <th>Reasoning / 1K</th>
              </tr>
            </thead>
            <tbody id="tblPricing"></tbody>
          </table>
        </div>
      </div>
    `;

    el.addEventListener('click', async (e) => {
      if (!e.target.closest('[data-pricing-action="save"]')) return;
      try {
        await api('PUT', '/api/v1/pricing', {
          pricing_version: el.querySelector('#prVer').value.trim(),
          provider: el.querySelector('#prProv').value.trim(),
          upstream_model: el.querySelector('#prModel').value.trim(),
          currency: el.querySelector('#prCurr').value.trim(),
          input_micros_per_1k: Number(el.querySelector('#prIn').value || 0),
          output_micros_per_1k: Number(el.querySelector('#prOut').value || 0),
          cached_input_micros_per_1k: Number(el.querySelector('#prCacheIn').value || 0),
          reasoning_micros_per_1k: Number(el.querySelector('#prReason').value || 0),
        });
        showToast('定价规则已保存');
        await load();
      } catch (err) {
        showToast(err.message, 'err');
      }
    });

    el.querySelector('#pricingSearch').addEventListener('input', (e) => {
      search = e.target.value.trim().toLowerCase();
      renderTable();
    });
  }

  function formatMicroCell(m) {
    const val = Number(m || 0);
    return `<span class="num">${val}</span> <span class="muted">(${esc(formatSpendMicros(val))})</span>`;
  }

  function renderTable() {
    if (!rootEl) return;
    const list = rules.filter((p) => {
      if (!search) return true;
      return (
        String(p.provider || '').toLowerCase().includes(search) ||
        String(p.upstream_model || '').toLowerCase().includes(search)
      );
    });
    rootEl.querySelector('#tblPricing').innerHTML =
      list
        .map(
          (p) => `<tr>
            <td><span class="badge neutral">${esc(p.pricing_version)}</span></td>
            <td><strong>${esc(p.provider)}</strong></td>
            <td><code>${esc(p.upstream_model)}</code></td>
            <td>${esc(p.currency)}</td>
            <td>${formatMicroCell(p.input_micros_per_1k)}</td>
            <td>${formatMicroCell(p.output_micros_per_1k)}</td>
            <td>${formatMicroCell(p.cached_input_micros_per_1k)}</td>
            <td>${formatMicroCell(p.reasoning_micros_per_1k)}</td>
          </tr>`
        )
        .join('') ||
      '<tr><td colspan="8"><div class="empty-state"><div class="empty-state-title">暂无定价规则</div></div></td></tr>';
  }

  async function load() {
    if (!rootEl) return;
    rules = (await api('GET', '/api/v1/pricing').catch(() => [])) || [];
    renderTable();
  }

  return { mount, render: () => {}, load };
}
