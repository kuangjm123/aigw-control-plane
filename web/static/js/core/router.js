// Navigation registry, RBAC tab guards, and URL Hash routing.

import { canAccessRoleGate } from './format.js';
import { roleFlags, state } from './store.js';

export const TAB_REGISTRY = [
  {
    id: 'overview',
    group: '工作台',
    label: '概览与接入指引',
    desc: '快速完成模型提供方配置、VirtualKey 签发与客户端接入',
    icon: 'layoutDashboard',
    gate: null,
  },
  {
    id: 'mykeys',
    group: '工作台',
    label: '我的虚拟密钥',
    desc: '集中查看、解密与使用分配给本人的专属 VirtualKey',
    icon: 'keyRound',
    gate: null,
  },
  {
    id: 'webchat',
    group: '工作台',
    label: 'AI 网页版对话',
    desc: '携带 VirtualKey 经由数据面直接发起多轮网页对话',
    icon: 'messageSquare',
    gate: null,
    wide: true,
  },
  {
    id: 'playground',
    group: '工作台',
    label: 'AI Playground 调试',
    desc: '直连数据面验证模型路由、协议转换、思考链与流式 TTFT',
    icon: 'terminal',
    gate: null,
  },
  {
    id: 'providers',
    group: '工作台',
    label: '模型提供方 & 密钥',
    desc: '配置上游 LLM 提供方、拉取在线模型目录并探测协议可用性',
    icon: 'cpu',
    gate: 'team_admin',
  },
  {
    id: 'routing',
    group: '工作台',
    label: '智能路由组',
    desc: '多策略调度、规则分流、缓存亲和、实时去向预览、Live Trace 与版本回滚',
    icon: 'gitBranch',
    gate: 'team_admin',
  },
  {
    id: 'teams',
    group: '工作台',
    label: '团队 & VirtualKey',
    desc: '管理团队成员角色、批量下发及单人签发 VirtualKey',
    icon: 'users',
    gate: 'team_or_admin',
  },
  {
    id: 'usage',
    group: '监控与审计',
    label: '用量、TTFT 与花费',
    desc: '追踪网关请求量、首字延迟、Token 构成与模型花费分布',
    icon: 'barChart',
    gate: 'audit',
  },
  {
    id: 'audit',
    group: '监控与审计',
    label: '审计日志',
    desc: '回溯控制面管理操作、权限变更与资源审计记录',
    icon: 'shieldCheck',
    gate: 'audit',
  },
  {
    id: 'pricing',
    group: '平台运维',
    label: '模型定价表',
    desc: '管理多模型输入/输出/缓存/思考 Token 的整数 micros 单价',
    icon: 'coins',
    gate: 'admin',
  },
  {
    id: 'nodes',
    group: '平台运维',
    label: '数据面节点 & 修订',
    desc: '观测 go-voy 数据面心跳、xDS ACK/NACK 与历史修订回滚',
    icon: 'server',
    gate: 'admin',
  },
  {
    id: 'users',
    group: '平台运维',
    label: '用户与权限管理',
    desc: '创建控制台账号并管理平台超级管理员权限',
    icon: 'userCog',
    gate: 'admin',
  },
  {
    id: 'advanced',
    group: '平台运维',
    label: '高级密钥与原始路由',
    desc: '操作底层 SDS 托管库（TLS/HMAC）与查看原始集群路由快照',
    icon: 'lock',
    gate: 'admin',
  },
  {
    id: 'gitops',
    group: '平台运维',
    label: 'GitOps YAML',
    desc: '声明式配置 Dry-Run Plan、原子 Apply 与脱敏 YAML 导出',
    icon: 'fileCode',
    gate: 'admin',
  },
];

export function getTabMeta(id) {
  return TAB_REGISTRY.find((t) => t.id === id) || TAB_REGISTRY[0];
}

export function getAccessibleTabs(flags = roleFlags()) {
  return TAB_REGISTRY.filter((t) => canAccessRoleGate(t.gate, flags));
}

export function parseHashTab() {
  if (typeof window === 'undefined') return 'overview';
  const raw = window.location.hash.replace(/^#\/?/, '').trim();
  if (!raw) return 'overview';
  return TAB_REGISTRY.some((t) => t.id === raw) ? raw : 'overview';
}

export function resolveSafeTab(requestedId, flags = roleFlags()) {
  const meta = TAB_REGISTRY.find((t) => t.id === requestedId);
  if (meta && canAccessRoleGate(meta.gate, flags)) return meta.id;
  return 'overview';
}

export function syncHash(tabId) {
  if (typeof window === 'undefined') return;
  const target = '#/' + tabId;
  if (window.location.hash !== target) {
    history.replaceState(null, '', target);
  }
  state.activeTab = tabId;
}
