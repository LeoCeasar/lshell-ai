'use strict';

const get = id => document.getElementById(id);
const nav = document.querySelectorAll('[data-view]');
const titles = {machines: '服务器', requests: '待审批', policy: '权限策略', audit: '审核日志'};
const statusLabels = {pending: '待生效', applied: '已应用', failed: '应用失败', offline: '离线', expired: '租约过期',
  PENDING: '待审批', CODE_ISSUED: '等待人工输码', APPROVED: '已批准', CONSUMED: '已消费', EXECUTING: '执行中',
  SUCCESS: '成功', FAILED: '失败', UNKNOWN: '结果未知', REVOKED: '已撤销', REJECTED: '已拒绝', EXPIRED: '已过期'};
const errorLabels = {ADMIN_IDENTITY_DENIED: '账号、密码或验证器动态码无效。',
  ADMIN_AUTHENTICATION_THROTTLED: '尝试次数过多，请稍后重试。', CSRF_DENIED: '会话校验失败，请刷新页面后重试。',
  SECOND_FACTOR_DENIED: '验证失败。请使用验证器中尚未用过的下一组动态码。',
  POLICY_PREVIEW_CHANGED: '策略或目标已变化，请重新生成预览。', REQUEST_CHANGED: '申请已变化，请重新打开详情。',
  INVALID_CAPABILITY_RULE: '能力决策、对象或限额超出可配置范围。', GROUP_NOT_FOUND: '分组不存在。',
  POLICY_NOT_APPLIED: '目标尚未确认相应策略，当前无法批准。', POLICY_DENIED: '当前有效中心策略不允许该操作。'};
const actionLabels = {approve: '直接授权执行', 'generate-code': '生成一次性密码', reject: '拒绝操作', revoke: '撤销授权'};
const decisionLabels = {deny: 'DENY', restrict: 'RESTRICT', allow: 'ALLOW', approval: 'APPROVAL', hard_deny: 'HARD_DENY'};
const limitLabels = {containers: '容器白名单', services: 'API 服务白名单', max_lines: '最大行数',
  max_output_bytes: '最大输出字节', timeout_seconds: '超时（秒）', cooldown_seconds: '冷却（秒）'};

let session = null;
let viewName = 'machines';
let viewEpoch = 0;
let dialogEpoch = 0;
let policyTarget = null;
let requestScope = 'pending';

class ConsoleError extends Error {
  constructor(code, status) {
    super(errorLabels[code] || `操作失败（${code}）。`);
    this.status = status;
  }
}

async function api(path, payload) {
  const owner = session;
  const options = {cache: 'no-store', credentials: 'same-origin'};
  if (payload !== undefined) {
    options.method = 'POST';
    options.headers = {'Content-Type': 'application/json'};
    if (owner) options.headers['X-DSS-CSRF'] = owner.csrf;
    options.body = JSON.stringify(payload);
  }
  let response;
  try {
    response = await fetch(`/management${path}`, options);
  } catch {
    throw new Error('连接失败。请刷新页面核对当前状态后再提交。');
  }
  const data = await response.json();
  if (!response.ok) {
    if (response.status === 401 && path !== '/login' && owner === session) signedOut();
    throw new ConsoleError(data.code || response.status, response.status);
  }
  return data;
}

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined && text !== null) element.textContent = String(text);
  if (className) element.className = className;
  return element;
}

function message(element, text, error = false) {
  element.textContent = text;
  element.hidden = !text;
  element.classList.toggle('error', error);
}

function button(label, act, className) {
  const item = node('button', label, className);
  item.type = 'button';
  item.addEventListener('click', async () => {
    item.disabled = true;
    try {
      await act();
    } catch (error) {
      message(get('notice'), error.message, true);
    } finally {
      item.disabled = false;
    }
  });
  return item;
}

function group(...elements) {
  const wrap = node('div', null, 'actions');
  wrap.append(...elements);
  return wrap;
}

function field(label, input) {
  const box = node('label', label);
  input.setAttribute('aria-label', label);
  box.append(input);
  return box;
}

function select(choices, selected) {
  const item = node('select');
  for (const [value, label] of choices) {
    const option = node('option', label);
    option.value = value;
    item.append(option);
  }
  if (selected !== undefined) item.value = selected;
  return item;
}

function definition(rows) {
  const list = node('dl', null, 'definition');
  for (const [label, value] of rows) {
    const dd = node('dd');
    dd.append(value instanceof Node ? value : (value ?? '—').toString());
    list.append(node('dt', label), dd);
  }
  return list;
}

function table(columns, values, empty) {
  if (!values.length) return node('p', empty, 'panel empty');
  const wrap = node('div', null, 'table-wrap');
  const tab = node('table');
  const header = tab.createTHead().insertRow();
  for (const label of columns) {
    const col = node('th', label);
    col.scope = 'col';
    header.append(col);
  }
  const body = tab.createTBody();
  for (const entries of values) {
    const row = body.insertRow();
    for (const entry of entries) row.insertCell().append(entry instanceof Node ? entry : (entry ?? '—').toString());
  }
  wrap.append(tab);
  return wrap;
}

function status(value) {
  const tone = ['applied', 'SUCCESS'].includes(value) ? ' good' :
    ['failed', 'expired', 'FAILED', 'UNKNOWN', 'EXPIRED'].includes(value) ? ' bad' :
    ['pending', 'PENDING', 'CODE_ISSUED'].includes(value) ? ' wait' : '';
  return node('span', statusLabels[value] || value || '未知', `status${tone}`);
}

function timestamp(value) {
  return value == null ? '未知' : new Date(value * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function showDialog(title, ...children) {
  dialogEpoch++;
  get('dialog-title').textContent = title;
  get('dialog-content').replaceChildren(...children);
  if (!get('dialog').open) get('dialog').showModal();
}

function closeDialog() {
  dialogEpoch++;
  if (get('dialog').open) get('dialog').close();
  get('dialog-content').replaceChildren();
}

function signedOut() {
  session = null;
  viewEpoch++;
  policyTarget = null;
  closeDialog();
  get('content').replaceChildren();
  get('console').hidden = true;
  get('login-view').hidden = false;
}

function signedIn(data) {
  session = data;
  get('username').textContent = data.username;
  get('login').reset();
  message(get('login-error'), '');
  get('login-view').hidden = true;
  get('console').hidden = false;
  return navigate('machines');
}

async function navigate(name, {keepNotice = false, focus = false} = {}) {
  if (!session) return;
  const epoch = ++viewEpoch;
  viewName = name;
  get('page-title').textContent = titles[name];
  for (const item of nav) {
    if (item.dataset.view === name) item.setAttribute('aria-current', 'page');
    else item.removeAttribute('aria-current');
  }
  if (focus) get('page-title').focus();
  if (!keepNotice) message(get('notice'), '');
  get('content').replaceChildren(node('p', '正在加载…', 'muted'));
  const loaders = {machines: machineView, requests: requestView, policy: policyView, audit: auditView};
  try {
    const content = await loaders[name]();
    if (epoch === viewEpoch) get('content').replaceChildren(content);
  } catch (error) {
    if (epoch === viewEpoch) {
      get('content').replaceChildren();
      message(get('notice'), error.message, true);
    }
  }
}

async function machineView() {
  const {machines, groups} = await api('/machines');
  const output = node('section', null, 'stack');
  const columns = ['服务器', '分组', '最近心跳', '已发布版本', '最后确认版本', '应用状态', ''];
  output.append(table(columns, machines.map(machine => {
    const state = group(status(machine.application_state));
    if (machine.lease_expired && machine.application_state !== 'expired') state.append(status('expired'));
    if (machine.application_state === 'offline') state.append(node('p', '新撤销尚未送达', 'muted'));
    return [node('strong', machine.machine_id), machine.group, timestamp(machine.last_seen), machine.published_version,
      machine.confirmed_version ?? '未知', state, button('查看策略', () => jumpPolicy('machine', machine.machine_id))];
  }), '暂无已注册的服务器。'));
  if (groups.length) {
    output.append(node('h2', '策略分组'), table(['分组', '版本', ''], groups.map(entry => [entry.name, entry.version,
      button('查看分组策略', () => jumpPolicy('group', entry.name))]), '暂无分组。'));
  }
  return output;
}

async function requestView() {
  const {requests} = await api(`/requests?scope=${requestScope}`);
  const output = node('section', null, 'stack');
  const scope = select([['pending', '仅待审批'], ['all', '最近所有申请']], requestScope);
  scope.addEventListener('change', () => { requestScope = scope.value; void navigate('requests'); });
  const picker = field('显示范围', scope);
  picker.className = 'filter';
  output.append(picker, table(['申请编号', '服务器', '申请者 UID', '操作', '状态', '有效期', ''], requests.map(request => {
    const {binding} = request;
    return [node('code', binding.request_id), binding.machine_id, binding.requester_uid, node('code', binding.operation),
      status(request.state), timestamp(request.expires_at), button('查看详情', () => requestDetail(binding.request_id))];
  }), '当前范围没有申请。'));
  return output;
}

async function requestDetail(id) {
  const owner = session;
  const view = viewEpoch;
  const dialog = ++dialogEpoch;
  const request = await api(`/requests/${encodeURIComponent(id)}`);
  if (owner !== session || view !== viewEpoch || dialog !== dialogEpoch) return;
  const {binding, source, result} = request;
  const details = definition([['申请编号', node('code', id)], ['服务器 / 绑定世代', `${binding.machine_id} / ${binding.binding_generation}`],
    ['申请者 UID', binding.requester_uid], ['来源', source.ssh_source || '由绑定机器上报，SSH 来源不可验证'],
    ['操作', node('code', binding.operation)], ['规范化参数', node('pre', JSON.stringify(binding.parameters, null, 2))],
    ['完整资源 ID', node('code', binding.resource_id)], ['原因', request.reason || '未提供'],
    ['风险影响', request.risk === 'container_restart' ? '容器重启可能中断服务。' : request.risk],
    ['申请有效期', timestamp(request.expires_at)], ['授权有效期', request.grant_expires_at ? timestamp(request.grant_expires_at) : '尚无有效授权'],
    ['允许次数', request.allowed_uses], ['状态', status(request.state)]]);
  const actions = group();
  if (['PENDING', 'CODE_ISSUED'].includes(request.state)) {
    for (const verb of ['approve', 'generate-code', 'reject']) {
      actions.append(button(actionLabels[verb], () => confirmRequest(request, verb), verb === 'approve' ? 'primary' : ''));
    }
  }
  if (['PENDING', 'CODE_ISSUED', 'APPROVED'].includes(request.state)) {
    actions.append(button(actionLabels.revoke, () => confirmRequest(request, 'revoke'), 'danger'));
  }
  const body = node('section', null, 'stack');
  body.append(details);
  if (result) body.append(node('h3', '执行状态摘要'), definition([['结果', status(result.state)],
    ['耗时（毫秒）', result.elapsed_ms], ['错误类别', result.error_code], ['输出日志缺失', result.log_missing ? '是' : '否']]));
  if (actions.childNodes.length) body.append(actions);
  showDialog('审批详情', body);
}

function confirmationForm(acknowledge, needsOtp, submitLabel, submit) {
  const form = node('form', null, 'stack');
  const check = node('input');
  check.type = 'checkbox';
  check.required = true;
  const yes = node('label', null, 'check');
  yes.append(check, acknowledge);
  form.append(yes);
  let otp;
  if (needsOtp) {
    otp = node('input');
    otp.name = 'confirmation-otp';
    otp.inputMode = 'numeric';
    otp.autocomplete = 'one-time-code';
    otp.pattern = '[0-9]{6}';
    otp.maxLength = 6;
    otp.required = true;
    form.append(field('验证器动态码（使用下一组未使用的码）', otp));
  }
  const error = node('p', null, 'error');
  error.role = 'alert';
  error.hidden = true;
  const proceed = node('button', submitLabel, 'primary');
  proceed.type = 'submit';
  form.append(group(proceed), error);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    proceed.disabled = true;
    try {
      const code = otp?.value;
      if (otp) otp.value = '';
      await submit(code);
    } catch (problem) {
      message(error, problem.message, true);
    } finally {
      proceed.disabled = false;
    }
  });
  return form;
}

function confirmRequest(request, verb) {
  const {binding} = request;
  const id = binding.request_id;
  const requiresOtp = verb === 'approve' || verb === 'generate-code';
  const description = definition([['申请', node('code', id)], ['服务器', binding.machine_id], ['操作', node('code', binding.operation)],
    ['资源', node('code', binding.resource_id)], ['当前状态', status(request.state)]]);
  const form = confirmationForm('我已核对该申请和目标资源。', requiresOtp, `确认${actionLabels[verb]}`, async otp => {
    const owner = session;
    const dialog = dialogEpoch;
    const result = await api(`/requests/${encodeURIComponent(id)}/${verb}`, {confirmed: true, expected_state: request.state,
      expected_digest: request.digest, expected_issue_revision: request.issue_revision, ...(requiresOtp ? {otp} : {})});
    if (owner !== session || dialog !== dialogEpoch || !form.isConnected || !get('dialog').open) return;
    if (result.code) {
      const content = node('section', null, 'stack');
      const code = node('output', result.code, 'code');
      content.append(code, node('p', `有效至 ${timestamp(result.expires_at)}。请由独立管理员在目标机可信终端人工输入。`),
        node('code', `dss-admin approval redeem ${id}`));
      showDialog('一次性密码', content);
      setTimeout(() => { code.textContent = '已过期'; }, Math.max(0, result.expires_at * 1000 - Date.now()));
    } else {
      closeDialog();
      message(get('notice'), `申请 ${id} · ${statusLabels[result.state]}`);
    }
    if (viewName === 'requests') await navigate('requests', {keepNotice: true});
  });
  const content = node('section', null, 'stack');
  content.append(description, form, group(button('返回详情', () => requestDetail(id))));
  showDialog(actionLabels[verb], content);
}

async function auditView(cursor) {
  const {events} = await api(cursor ? `/audit?before=${cursor}` : '/audit');
  const output = node('section', null, 'stack');
  output.append(table(['时间', '事件', '操作者', '服务器', '申请', ''], events.map(event => [timestamp(event.timestamp),
    node('code', event.action), event.actor ?? event.actor_type, event.machine_id,
    event.request_id ? button(event.request_id, () => requestDetail(event.request_id)) : '—',
    button('事件详情', () => showDialog('审核事件', definition([['事件编号', event.id], ['事件', event.action],
      ['操作者', event.actor ?? event.actor_type], ['机器 / 绑定', event.machine_id ? `${event.machine_id} / ${event.generation ?? '未知'}` : '—'],
      ['详情', node('pre', JSON.stringify(event.details, null, 2))],
      ['申请上下文', event.request_context ? node('pre', JSON.stringify(event.request_context, null, 2)) : '—']]))),
  ]), '暂无审核记录。'));
  if (events.length === 50) output.append(group(button('查看更早事件', async () => {
    const next = await auditView(events.at(-1).id);
    if (viewName === 'audit') get('content').replaceChildren(next);
  })));
  return output;
}

function jumpPolicy(scope, target) {
  policyTarget = {scope, target};
  return navigate('policy', {focus: true});
}

function editableRule(capability, current, save) {
  const form = node('form', null, 'policy-editor');
  const mode = select([['inherit', '继承（删除本层规则）'], ...capability.decisions.map(value => [value, decisionLabels[value]])],
    current ? current.decision : 'inherit');
  const online = node('input');
  online.type = 'checkbox';
  online.checked = current?.requires_online === true;
  const onlineLabel = node('label', null, 'check');
  onlineLabel.append(online, '必须在线确认');
  form.append(field('决策', mode), onlineLabel);
  const fields = {};
  for (const [name, maximum] of Object.entries(capability.limits)) {
    const list = ['containers', 'services'].includes(name);
    const input = node(list ? 'textarea' : 'input');
    if (!list) {
      input.type = 'number';
      input.min = name === 'cooldown_seconds' ? '1800' : '1';
      input.max = maximum;
    } else input.placeholder = '每行填写一个已批准的名称';
    const prior = current?.constraints?.[name];
    input.value = list ? (prior || []).join('\n') : (prior ?? '');
    fields[name] = {input, list};
    form.append(field(limitLabels[name], input));
  }
  function adjust() {
    const usable = mode.value !== 'inherit' && mode.value !== 'deny';
    online.disabled = !usable;
    for (const {input, list} of Object.values(fields)) {
      input.disabled = !usable;
      input.required = usable && list;
    }
  }
  mode.addEventListener('change', adjust);
  adjust();
  const add = node('button', '保存到待发布草稿', 'primary');
  add.type = 'submit';
  const controls = group(add);
  controls.classList.add('full');
  form.append(controls);
  form.addEventListener('submit', event => {
    event.preventDefault();
    const constraints = {};
    for (const [name, {input, list}] of Object.entries(fields)) {
      if (!input.disabled && input.value.trim()) constraints[name] = list ? input.value.trim().split('\n').map(x => x.trim()).filter(Boolean) : input.valueAsNumber;
    }
    save(mode.value === 'inherit' ? null : {decision: mode.value, requires_online: !online.disabled && online.checked, constraints});
    closeDialog();
  });
  return form;
}

function diffRows(before, after) {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].sort().filter(key =>
    JSON.stringify(before[key]) !== JSON.stringify(after[key])).map(key => [key, before[key] ?? null, after[key] ?? null]);
}

async function previewPolicy(candidate) {
  const owner = session;
  const view = viewEpoch;
  const dialog = ++dialogEpoch;
  const preview = await api('/policy/preview', {candidate});
  if (owner !== session || view !== viewEpoch || dialog !== dialogEpoch) return;
  const output = node('section', null, 'stack');
  output.append(node('p', `${candidate.target} · ${preview.machines.length} 台服务器`));
  function appendDiff(label, before, after) {
    const rows = diffRows(before, after);
    const detail = node('details', null, 'diff');
    detail.open = preview.machines.length <= 4;
    detail.append(node('summary', `${label} · ${rows.length} 项规则变化`),
      table(['能力', '变更前', '变更后'], rows.map(([key, old, next]) => [node('code', key),
        node('pre', JSON.stringify(old)), node('pre', JSON.stringify(next))]), '无规则变化。'));
    output.append(detail);
  }
  appendDiff('本层规则', preview.previous_permissions, preview.permissions);
  for (const machine of preview.machines) {
    const groupChange = machine.previous_group === machine.group ? '' : ` · 分组 ${machine.previous_group ?? '无'} → ${machine.group ?? '无'}`;
    appendDiff(`${machine.machine_id} · 已发布 v${machine.previous_version}${groupChange}`, machine.previous.permissions, machine.candidate.permissions);
  }
  if (preview.requires_otp) output.append(node('p', '此变更会扩大中心策略权限，需要再次验证。', 'notice'));
  const form = confirmationForm('我已核对候选规则、受影响的服务器及版本。', preview.requires_otp, '确认发布', async otp => {
    const publishDialog = dialogEpoch;
    const result = await api('/policy/publish', {candidate, confirmation: preview.digest, ...(preview.requires_otp ? {otp} : {})});
    if (owner !== session || publishDialog !== dialogEpoch || !form.isConnected || !get('dialog').open) return;
    closeDialog();
    policyTarget = {scope: candidate.scope, target: candidate.target};
    message(get('notice'), `已发布${result.group_version ? `分组 v${result.group_version}，` : ''}${Object.keys(result.versions).length} 台服务器等待回执。`);
    await navigate('policy', {keepNotice: true});
  });
  output.append(form);
  showDialog('验证及差异预览', output);
}

async function policyView() {
  const [{machines, groups}, {capabilities}] = await Promise.all([api('/machines'), api('/policy/catalog')]);
  const output = node('section', null, 'stack');
  const pick = node('div', null, 'panel policy-picker');
  const initialScope = policyTarget?.scope ?? (machines.length ? 'machine' : 'group');
  const scope = select([['machine', '单台服务器'], ['group', '分组']], initialScope);
  const available = scope.value === 'machine' ? machines.map(m => m.machine_id) : groups.map(g => g.name);
  const target = select(available.map(name => [name, name]), available.includes(policyTarget?.target) ? policyTarget.target : available[0]);
  scope.addEventListener('change', () => { policyTarget = {scope: scope.value}; void navigate('policy'); });
  target.addEventListener('change', () => { void jumpPolicy(scope.value, target.value); });
  pick.append(field('配置范围', scope), field('策略目标', target));
  output.append(pick, group(button('新建分组', () => newGroup(groups))));
  if (!target.value) {
    output.append(node('p', '当前范围暂无可配置的策略。', 'panel empty'));
    return output;
  }
  const selection = {scope: scope.value, target: target.value};
  const detail = await api(`/policy/${selection.scope}/${encodeURIComponent(selection.target)}`);
  const edit = node('section', null, 'panel stack');
  const changes = new Map();
  const search = node('input');
  search.type = 'search';
  search.placeholder = '例如 docker.logs';
  const heading = node('div', null, 'toolbar');
  heading.append(node('h2', `${detail.target} · v${detail.version}`),
    node('p', selection.scope === 'group' ? `分组成员 ${detail.members.join('、') || '无'}` : '机器实际生效规则还受本地边界约束。', 'muted'));
  const top = node('div', null, 'toolbar');
  const searchLabel = field('搜索能力', search);
  searchLabel.className = 'filter';
  const currentGroup = selection.scope === 'machine' ? detail.group ?? '' : null;
  let member;
  if (currentGroup !== null) {
    member = select([['', '无分组'], ...groups.map(entry => [entry.name, entry.name])], currentGroup);
    member.addEventListener('change', updateDraft);
    top.append(field('所属分组', member));
  }
  top.append(searchLabel);
  const draft = node('p', null, 'muted');
  const check = button('验证并预览', () => previewPolicy({...selection, action: 'edit', changes: Object.fromEntries(changes),
    ...(member && member.value !== currentGroup ? {group: member.value || null} : {})}), 'primary');
  function updateDraft() {
    draft.textContent = `草稿包含 ${changes.size} 项规则变更${member && member.value !== currentGroup ? '及分组变更' : ''}。`;
  }
  const items = node('div');
  function rows() {
    const filter = search.value.trim().toLowerCase();
    const entries = capabilities.filter(capability => `${capability.id} ${capability.category}`.includes(filter));
    items.replaceChildren(table(['能力及示例', '可用性 / 后端', '产品默认', '中心决策及来源', '白名单及限制', ''], entries.map(cap => {
      const effective = detail.effective[cap.id];
      const own = detail.permissions[cap.id];
      const summary = node('div', null, 'stack');
      summary.append(node('code', cap.id));
      if (cap.example) summary.append(node('small', cap.example, 'muted'));
      const origin = own ? (selection.scope === 'group' ? '分组规则' : '单机规则') : (effective ? `分组 ${detail.group}` : '产品默认');
      const values = node('div', null, 'stack');
      values.append(node('strong', decisionLabels[effective?.decision || cap.default_decision]), node('small', origin, 'muted'));
      if (effective?.requires_online) values.append(node('small', '要求在线确认'));
      if (cap.minimum_decision) values.append(node('small', `最低 ${decisionLabels[cap.minimum_decision]}`));
      const availability = {reviewed: '可配置，目标机须支持', hard_deny: '产品安全规则', unsupported: '不支持', planned: '尚未开放'};
      const display = group(node('span', availability[cap.status]), cap.backend ? node('code', cap.backend) : node('span', '—'));
      const configure = button(changes.has(cap.id) ? '已加入草稿' : '编辑', () => {
        const rule = changes.has(cap.id) ? changes.get(cap.id) : own ?? effective;
        const form = editableRule(cap, rule, change => { changes.set(cap.id, change); updateDraft(); rows(); });
        showDialog(`编辑 ${cap.id}`, form);
      });
      configure.disabled = !cap.editable;
      return [summary, display, cap.default_decision.toUpperCase(), values,
        effective && Object.keys(effective.constraints).length ? node('pre', JSON.stringify(effective.constraints)) : '—', configure];
    }), '没有匹配的能力。'));
  }
  search.addEventListener('input', rows);
  updateDraft();
  rows();
  const now = button('恢复产品默认', () => previewPolicy({...selection, action: 'reset'}));
  const version = select(detail.history.map(item => [item, `v${item}`]));
  version.setAttribute('aria-label', '回滚目标版本');
  const rollback = button('预览回滚', () => previewPolicy({...selection, action: 'rollback', version: Number(version.value)}));
  edit.append(heading, top, draft, group(check, now), group(version, rollback), items);
  output.append(edit);
  return output;
}

function newGroup(groups) {
  const form = node('form', null, 'stack');
  const name = node('input');
  name.required = true;
  name.maxLength = 128;
  name.pattern = '[A-Za-z0-9][A-Za-z0-9_.\\-]{0,127}';
  const action = node('button', '验证并预览', 'primary');
  action.type = 'submit';
  const error = node('p', null, 'error');
  error.role = 'alert';
  error.hidden = true;
  form.append(field('分组名称', name), group(action), error);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    action.disabled = true;
    try {
      if (groups.some(entry => entry.name === name.value)) throw new Error('此分组已存在。');
      await previewPolicy({scope: 'group', target: name.value, action: 'edit', changes: {}});
    } catch (problem) {
      message(error, problem.message, true);
    } finally {
      action.disabled = false;
    }
  });
  showDialog('新建策略分组', form);
}

get('login').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const credentials = Object.fromEntries(new FormData(form));
    form.elements.password.value = '';
    form.elements.otp.value = '';
    await signedIn(await api('/login', credentials));
  } catch (error) {
    message(get('login-error'), error.message, true);
  } finally {
    submit.disabled = false;
  }
});

for (const item of nav) item.addEventListener('click', () => { void navigate(item.dataset.view, {focus: true}); });
get('refresh').addEventListener('click', () => { void navigate(viewName); });
get('logout').addEventListener('click', async () => {
  const owner = session;
  try {
    await api('/logout', {});
    if (owner === session) signedOut();
  } catch (error) {
    message(get('notice'), error.message, true);
  }
});
get('close-dialog').addEventListener('click', closeDialog);
get('dialog').addEventListener('cancel', event => { event.preventDefault(); closeDialog(); });
window.addEventListener('pagehide', () => { closeDialog(); get('login').reset(); });
window.addEventListener('pageshow', event => { if (event.persisted) window.location.reload(); });
api('/session').then(signedIn).catch(error => {
  signedOut();
  if (error.status !== 401) message(get('login-error'), error.message, true);
});
