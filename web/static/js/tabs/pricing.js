// Model Pricing & Billing Rules Tab — models.dev Auto-Sync Catalog, Cost Simulator, Overrides/RateWindows & Manual Rules.

import { api } from '../core/api.js';
import { esc, formatSpendMicros } from '../core/format.js';
import { icon } from '../ui/icons.js';
import { showToast } from '../ui/toast.js';
import { createPricingCatalogController } from './pricing-catalog.js';

const EXAMPLE_OVERRIDES = {
  model_prices: {
    'custom/my-model': { input: 1.5, output: 6.0, cache_read: 0.15, cache_write: 1.875 },
  },
  free_models: ['ollama/llama3.2'],
  providers: {
    deepseek: {
      price_rate: 1.0,
      rate_windows: [{ days: [1, 2, 3, 4, 5], start: '00:30', end: '08:30', rate: 0.5 }],
    },
  },
};

export function createPricingTab() {
  let rootEl = null;
  let catalogCtrl = null;
  let rules = [];
  let search = '';
  let subTab = 'catalog';

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel panel-accent">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('zap')}<span>models.dev 自动定价目录（三层缓存 + 离线兜底）</span></h3>
            <p class="panel-subtitle">系统启动时自动加载本地缓存或内置快照，并每 24 小时后台增量同步最新模型单价。</p>
          </div>
          <div class="panel-actions">
            <span id="catSourceBadge" class="badge info">加载中...</span>
            <button id="btnSyncCatalog" type="button" class="btn btn-primary btn-sm" data-pricing-action="syncCatalog">
              ${icon('refresh', 'icon-sm')} 立即同步 models.dev
            </button>
          </div>
        </div>
        <div class="row row-between">
          <div class="row">
            <span>覆盖提供方：<strong id="catProvCount" class="num">0</strong></span>
            <span>·</span>
            <span>模型条目：<strong id="catModelCount" class="num">0</strong></span>
            <span>·</span>
            <span>更新时间：<code id="catUpdatedAt">-</code></span>
          </div>
          <div class="segmented" role="tablist" aria-label="定价功能视图">
            <button type="button" class="active" data-pricing-sub="catalog">目录浏览</button>
            <button type="button" data-pricing-sub="simulator">费用试算器</button>
            <button type="button" data-pricing-sub="overrides">覆盖与倍率</button>
            <button type="button" data-pricing-sub="manual">手动规则表</button>
          </div>
        </div>
        <div id="catSyncErr" class="callout warn mt-sm hidden"></div>
      </div>

      <!-- Sub-view 1: Catalog Browser -->
      <div id="pricingSub-catalog" class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('layers')}<span>自动同步模型单价目录（USD / 1M Tokens）</span></h3>
          </div>
          <div class="search-box">
            ${icon('search', 'icon-sm')}
            <label for="catModelSearch" class="sr-only">搜索目录模型</label>
            <input id="catModelSearch" type="search" placeholder="搜索 openai、claude、deepseek、gpt-5..." />
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Provider</th>
                <th>模型 ID / 规范原厂 ID</th>
                <th>Input / 1M</th>
                <th>Output / 1M</th>
                <th>Cache Read</th>
                <th>Cache Write</th>
                <th>特性（阶梯 / 峰谷 / 1h）</th>
              </tr>
            </thead>
            <tbody id="tblCatalogModels"></tbody>
          </table>
        </div>
      </div>

      <!-- Sub-view 2: Interactive Cost & Tariff Simulator -->
      <div id="pricingSub-simulator" class="panel hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('activity')}<span>多级费率解析与费用试算器</span></h3>
            <p class="panel-subtitle">实时验证模型名归一化、原厂兜底、自定义覆盖、渠道倍率、长上下文阶梯与 1h 缓存写算费。</p>
          </div>
        </div>
        <div class="form-grid">
          <div class="form-item"><label for="simProv">提供方 (Provider)</label><input id="simProv" type="text" value="anthropic" placeholder="openai / anthropic / deepseek" /></div>
          <div class="form-item"><label for="simModel">请求模型 (Model)</label><input id="simModel" type="text" value="claude-sonnet-4-5" placeholder="如 us.anthropic.claude-opus-4.6" /></div>
          <div class="form-item"><label for="simServed">上游实际模型 (Served，可选)</label><input id="simServed" type="text" placeholder="留空表示与请求模型一致" /></div>
          <div class="form-item"><label for="simIn">普通输入 Tokens (Input)</label><input id="simIn" type="number" value="10000" /></div>
          <div class="form-item"><label for="simOut">输出 Tokens (含思考 Output)</label><input id="simOut" type="number" value="2000" /></div>
          <div class="form-item"><label for="simCR">缓存读取 (Cache Read)</label><input id="simCR" type="number" value="50000" /></div>
          <div class="form-item"><label for="simCW">缓存写入总计 (Cache Write)</label><input id="simCW" type="number" value="5000" /></div>
          <div class="form-item"><label for="simCW1h">其中 1h TTL 写入 (CacheWrite1h)</label><input id="simCW1h" type="number" value="2000" /></div>
        </div>
        <div class="row mb-md">
          <button type="button" class="btn btn-primary" data-pricing-action="simulate">${icon('play', 'icon-sm')} 立即试算单价与费用</button>
        </div>
        <div id="simResultBox"></div>
      </div>

      <!-- Sub-view 3: User Overrides, PriceRate & RateWindows -->
      <div id="pricingSub-overrides" class="panel hidden">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('coins')}<span>自定义单价覆盖、渠道倍率与时段窗口 (JSON)</span></h3>
            <p class="panel-subtitle">支持 <code>provider/model</code>、<code>provider/*</code>、<code>*/model</code> 显式覆盖、<code>price_rate</code> / <code>key_price_rates</code> 折扣倍率与跨午夜 <code>rate_windows</code>。</p>
          </div>
          <div class="panel-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-pricing-action="fillOverrideExample">填入配置示例</button>
            <button type="button" class="btn btn-primary btn-sm" data-pricing-action="saveOverrides">保存覆盖配置</button>
          </div>
        </div>
        <div class="form-item">
          <label for="pricingOverridesJSON">Overrides JSON</label>
          <textarea id="pricingOverridesJSON" rows="12" placeholder='{"model_prices": {}, "free_models": [], "providers": {}}'></textarea>
        </div>
      </div>

      <!-- Sub-view 4: Legacy Manual Pricing Rules (micros / 1K) -->
      <div id="pricingSub-manual" class="hidden">
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <h3 class="panel-title">${icon('coins')}<span>手动整数单价表（micros / 1K tokens，最高优先级）</span></h3>
            </div>
          </div>
          <div class="form-grid">
            <div class="form-item"><label for="prVer">价格版本</label><input id="prVer" type="text" value="v1" /></div>
            <div class="form-item"><label for="prProv">Provider</label><input id="prProv" type="text" value="openai" /></div>
            <div class="form-item"><label for="prModel">上游模型 (* 为默认)</label><input id="prModel" type="text" value="gpt-4o" /></div>
            <div class="form-item"><label for="prCurr">币种</label><input id="prCurr" type="text" value="USD" /></div>
            <div class="form-item"><label for="prIn">Input (micros/1K)</label><input id="prIn" type="number" value="2500" /></div>
            <div class="form-item"><label for="prOut">Output (micros/1K)</label><input id="prOut" type="number" value="10000" /></div>
            <div class="form-item"><label for="prCacheIn">Cache Read (micros/1K)</label><input id="prCacheIn" type="number" value="1250" /></div>
            <div class="form-item"><label for="prReason">Reasoning (micros/1K)</label><input id="prReason" type="number" value="0" /></div>
          </div>
          <button type="button" class="btn btn-primary" data-pricing-action="save">保存手动定价规则</button>
        </div>
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap"><h3 class="panel-title">${icon('layers')}<span>已生效手动规则</span></h3></div>
            <div class="search-box">${icon('search', 'icon-sm')}<label for="pricingSearch" class="sr-only">搜索手动规则</label><input id="pricingSearch" type="search" placeholder="筛选 Provider 或模型..." /></div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>版本</th><th>Provider</th><th>模型</th><th>币种</th><th>Input/1K</th><th>Output/1K</th><th>CacheRead/1K</th><th>Reasoning/1K</th></tr></thead>
              <tbody id="tblPricing"></tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    catalogCtrl = createPricingCatalogController(el);

    el.addEventListener('click', async (e) => {
      const subBtn = e.target.closest('[data-pricing-sub]');
      if (subBtn) {
        switchSubTab(subBtn.dataset.pricingSub);
        return;
      }
      const btn = e.target.closest('[data-pricing-action]');
      if (!btn) return;
      const act = btn.dataset.pricingAction;
      if (act === 'syncCatalog') return catalogCtrl.syncNow(btn);
      if (act === 'simulate') return catalogCtrl.runSimulator();
      if (act === 'fillOverrideExample') {
        el.querySelector('#pricingOverridesJSON').value = JSON.stringify(EXAMPLE_OVERRIDES, null, 2);
        return;
      }
      if (act === 'saveOverrides') {
        try {
          const parsed = JSON.parse(el.querySelector('#pricingOverridesJSON').value || '{}');
          const saved = await api('PUT', '/api/v1/pricing/overrides', parsed);
          el.querySelector('#pricingOverridesJSON').value = JSON.stringify(saved, null, 2);
          showToast('自定义价格与倍率配置已保存并立即生效');
        } catch (err) {
          showToast('保存失败：' + err.message, 'err');
        }
        return;
      }
      if (act === 'save') {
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
          showToast('手动定价规则已保存');
          await loadManualRules();
        } catch (err) {
          showToast(err.message, 'err');
        }
      }
    });

    let searchTimer = null;
    el.querySelector('#catModelSearch').addEventListener('input', (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => catalogCtrl.loadCatalogModels(e.target.value), 160);
    });
    el.querySelector('#pricingSearch').addEventListener('input', (e) => {
      search = e.target.value.trim().toLowerCase();
      renderManualTable();
    });
  }

  function switchSubTab(next) {
    subTab = next;
    rootEl.querySelectorAll('[data-pricing-sub]').forEach((b) => b.classList.toggle('active', b.dataset.pricingSub === next));
    ['catalog', 'simulator', 'overrides', 'manual'].forEach((id) => {
      rootEl.querySelector('#pricingSub-' + id).classList.toggle('hidden', id !== next);
    });
  }

  function renderManualTable() {
    const list = rules.filter((p) => !search || `${p.provider} ${p.upstream_model}`.toLowerCase().includes(search));
    const fmt = (m) => `<span class="num">${Number(m || 0)}</span> <span class="muted">(${esc(formatSpendMicros(m))})</span>`;
    rootEl.querySelector('#tblPricing').innerHTML =
      list
        .map((p) => `<tr><td><span class="badge neutral">${esc(p.pricing_version)}</span></td><td><strong>${esc(p.provider)}</strong></td><td><code>${esc(p.upstream_model)}</code></td><td>${esc(p.currency)}</td><td>${fmt(p.input_micros_per_1k)}</td><td>${fmt(p.output_micros_per_1k)}</td><td>${fmt(p.cached_input_micros_per_1k)}</td><td>${fmt(p.reasoning_micros_per_1k)}</td></tr>`)
        .join('') || '<tr><td colspan="8"><div class="empty-state"><div class="empty-state-title">暂无手动规则（已默认由 models.dev 目录自动计费）</div></div></td></tr>';
  }

  async function loadManualRules() {
    rules = (await api('GET', '/api/v1/pricing').catch(() => [])) || [];
    renderManualTable();
  }

  async function loadOverrides() {
    const ov = await api('GET', '/api/v1/pricing/overrides').catch(() => null);
    if (ov && rootEl) rootEl.querySelector('#pricingOverridesJSON').value = JSON.stringify(ov, null, 2);
  }

  async function load() {
    if (!rootEl) return;
    switchSubTab(subTab);
    await Promise.all([
      catalogCtrl.loadStatus(),
      catalogCtrl.loadCatalogModels(rootEl.querySelector('#catModelSearch').value || ''),
      loadOverrides(),
      loadManualRules(),
    ]);
  }

  return { mount, render: () => {}, load };
}
