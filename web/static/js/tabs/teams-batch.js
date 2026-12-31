// Sub-module for Teams tab: one-click Batch VirtualKey issuance for all active team members.

import { api } from '../core/api.js';
import { esc, parseBudgetUSDToMicros } from '../core/format.js';
import { state } from '../core/store.js';
import { showToast } from '../ui/toast.js';

export function createBatchIssueController(rootEl, { fetchMembers, onIssued }) {
  function syncFromChecks() {
    const pickedModels = [];
    const pickedIDs = [];
    rootEl.querySelectorAll('#batchProviderChecks input[type="checkbox"][data-pool]').forEach((cb) => {
      if (cb.checked) {
        const pid = cb.getAttribute('data-prov-id');
        if (pid && !pickedIDs.includes(pid)) pickedIDs.push(pid);
        (cb.getAttribute('data-models') || '')
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean)
          .forEach((m) => {
            if (!pickedModels.includes(m)) pickedModels.push(m);
          });
      }
    });
    rootEl.querySelector('#batchModels').value = pickedModels.length > 0 ? pickedModels.join(', ') : '*';
    const pref = rootEl.querySelector('#batchPrefix');
    if (!pref.dataset.userEdited) pref.value = pickedIDs.join('+');
  }

  function renderProviderChoices() {
    const team = rootEl.querySelector('#batchTeam').value;
    const visible = state.providers.filter((pv) => pv.scope === 'PLATFORM' || pv.owner_team_id === team);
    const wrap = rootEl.querySelector('#batchProviderChecks');
    if (!visible.length) {
      wrap.innerHTML = '<span class="muted">当前团队暂无可用提供方，可直接下发全通配 * 密钥</span>';
      rootEl.querySelector('#batchModels').value = '*';
      return;
    }
    wrap.innerHTML = visible
      .map((pv, idx) => {
        const tag = pv.scope === 'TEAM' ? `团队:${esc(pv.owner_team_id)}` : '平台共享';
        return `<label class="prov-check">
          <input type="checkbox" data-pool="${esc(pv.pool_name)}" data-prov-id="${esc(pv.id)}" data-models="${esc((pv.models || []).join(','))}" ${idx === 0 ? 'checked' : ''} />
          <span>${esc(pv.id)}</span>
          <span class="badge ${pv.scope === 'TEAM' ? 'info' : 'warn'}">${tag}</span>
        </label>`;
      })
      .join('');
    syncFromChecks();
  }

  async function loadTeamInfo() {
    const team = rootEl.querySelector('#batchTeam').value;
    if (!team) return;
    renderProviderChoices();
    const mems = await fetchMembers(team);
    rootEl.querySelector('#batchActiveCount').textContent = (mems || []).filter((m) => m.status === 'STATUS_ACTIVE').length;
  }

  async function executeBatchIssue(btn) {
    const team = rootEl.querySelector('#batchTeam').value;
    if (!team) return showToast('请先选择目标团队', 'err');
    const pools = Array.from(rootEl.querySelectorAll('#batchProviderChecks input[type="checkbox"][data-pool]:checked'))
      .map((cb) => cb.getAttribute('data-pool'))
      .filter(Boolean);
    const models = rootEl.querySelector('#batchModels').value.split(',').map((x) => x.trim()).filter(Boolean);
    const budgetInput = rootEl.querySelector('#batchBudgetUSD');
    const parsedBudget = parseBudgetUSDToMicros(budgetInput ? budgetInput.value : '');
    if (!parsedBudget.ok) return showToast(parsedBudget.error, 'err');

    btn.disabled = true;
    try {
      const payload = {
        provider_pools: pools,
        display_name_prefix: rootEl.querySelector('#batchPrefix').value.trim(),
        allowed_models: models.length ? models : undefined,
        skip_existing: rootEl.querySelector('#batchSkipExisting').checked,
      };
      if (parsedBudget.micros) payload.lifetime_budget_micros = parsedBudget.micros;
      const res = await api('POST', `/api/v1/teams/${encodeURIComponent(team)}/virtual-keys/batch-issue`, payload);
      rootEl.querySelector('#batchResultBox').classList.remove('hidden');
      rootEl.querySelector('#batchResultSummary').textContent = `批量下发完成：团队 ${team} 共 ${res.total_members} 名启用成员，新签发 ${(res.issued || []).length} 个，跳过 ${(res.skipped || []).length} 个`;
      const rows = [];
      (res.issued || []).forEach((v) => {
        rows.push(`<tr>
          <td><strong>${esc(v.member_id)}</strong></td>
          <td><span class="badge ok">新签发</span></td>
          <td><code>${esc(v.key_id)}</code></td>
          <td>${esc(v.display_name || '-')}</td>
          <td><div class="row row-gap-sm"><code class="break-all">${esc(v.token)}</code><button type="button" class="btn btn-secondary btn-xs" data-team-action="copyRaw" data-copy-val="${esc(v.token)}" data-copy-label="${esc(v.member_id)} 的密钥">复制</button></div></td>
        </tr>`);
      });
      (res.skipped || []).forEach((s) => {
        rows.push(`<tr>
          <td>${esc(s.member_id)}</td>
          <td><span class="badge warn">已跳过</span></td>
          <td>${s.key_id ? `<code>${esc(s.key_id)}</code>` : '-'}</td>
          <td colspan="2" class="muted">${esc(s.reason)}</td>
        </tr>`);
      });
      rootEl.querySelector('#tblBatchResult').innerHTML = rows.join('') || '<tr><td colspan="5" class="muted">暂无成员</td></tr>';
      showToast(`成功为 ${(res.issued || []).length} 名成员下发专属虚拟密钥`);
      await onIssued();
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  return { syncFromChecks, loadTeamInfo, executeBatchIssue };
}
