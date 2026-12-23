// Declarative GitOps YAML Workbench Tab (Admin).

import { api, apiText } from '../core/api.js';
import { icon } from '../ui/icons.js';
import { confirmModal } from '../ui/modal.js';
import { copyText, showToast } from '../ui/toast.js';

export function createGitOpsTab({ onRefreshBootstrap }) {
  let rootEl = null;

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('fileCode')}<span>声明式 YAML GitOps 工作台</span></h3>
            <p class="panel-subtitle">粘贴多文档 YAML（<code>aigw.govoy.io/v1alpha1</code>）执行 Dry-Run Diff 或原子应用。</p>
          </div>
          <div class="panel-actions">
            <button type="button" class="btn btn-secondary btn-sm" data-gitops-action="export">
              ${icon('refresh', 'icon-sm')} 导出当前脱敏 YAML
            </button>
            <button type="button" class="btn btn-secondary btn-sm" data-gitops-action="copyYAML">
              ${icon('copy', 'icon-sm')} 复制 YAML
            </button>
          </div>
        </div>

        <div class="form-item mb-md">
          <label for="gitopsYAML">YAML 声明文档</label>
          <textarea id="gitopsYAML" rows="13" placeholder="粘贴多文档 YAML (aigw.govoy.io/v1alpha1)..."></textarea>
        </div>

        <div class="row mb-md">
          <button type="button" class="btn btn-secondary" data-gitops-action="plan">Dry-Run Plan (Diff)</button>
          <button type="button" class="btn btn-primary" data-gitops-action="apply">原子 Apply</button>
        </div>

        <div class="form-item">
          <label for="gitopsOut">执行结果输出</label>
          <pre id="gitopsOut">等待执行 Plan 或 Apply...</pre>
        </div>
      </div>
    `;

    el.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-gitops-action]');
      if (!btn) return;
      const act = btn.dataset.gitopsAction;
      const yamlEl = el.querySelector('#gitopsYAML');
      const outEl = el.querySelector('#gitopsOut');

      try {
        if (act === 'export') {
          const text = await apiText('GET', '/api/v1/gitops/export');
          yamlEl.value = text;
          showToast('已导出当前脱敏配置 YAML');
        } else if (act === 'copyYAML') {
          await copyText(yamlEl.value, 'YAML 文档', btn);
        } else if (act === 'plan' || act === 'apply') {
          if (!yamlEl.value.trim()) {
            showToast('请先输入或导出 YAML 文档', 'err');
            return;
          }
          if (act === 'apply') {
            const ok = await confirmModal({
              title: '确认原子 Apply GitOps YAML',
              message: '将原子应用当前 YAML 配置并触发数据面 xDS 更新。建议先执行 Dry-Run Plan 核对 Diff。',
              confirmText: '确认 Apply',
            });
            if (!ok) return;
          }
          const res = await api('POST', '/api/v1/gitops/' + act, { yaml: yamlEl.value, prune: false });
          outEl.textContent = JSON.stringify(res, null, 2);
          if (act === 'apply') {
            showToast('GitOps YAML 已成功应用');
            await onRefreshBootstrap();
          } else {
            showToast('Dry-Run Plan 完成');
          }
        }
      } catch (err) {
        outEl.textContent = 'ERROR: ' + err.message;
        showToast(err.message, 'err');
      }
    });
  }

  return { mount, render: () => {}, load: async () => {} };
}
