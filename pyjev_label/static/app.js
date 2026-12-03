'use strict';

const $ = (id) => document.getElementById(id);
const state = {
  token: '', stats: null, filters: {status: 'pending', issue: 'all', q: '', dataset: '', page: 1, page_size: 30},
  items: [], total: 0, detail: null, baseline: '', busy: false, listSequence: 0,
  detailSequence: 0, toastTimer: null, activeJob: null, exportPurpose: 'review', leaveResolver: null,
};
const statusNames = {pending: '待审核', reviewed: '已审核', needs_context: '待补上下文', excluded: '已排除'};
const issueNames = {conflict: '标签冲突', duplicate: '重复文本', old_test: '旧测试重合', oversize: '超长输入', audit: '重点审核'};
const reasonNames = {
  cross_dataset_exact_label_disagreement: '与旧数据原文相同，但来源标签相反。',
  cross_dataset_normalized_label_disagreement: '与旧数据归一化文本相同，但来源标签相反。',
  exceeds_current_input_limit: '文本超过当前分类器的输入长度上限。',
  semantically_inspected_audit_only: '已做过语义抽查，应留在审核或开发材料中。',
  label_or_missing_context_question: '来源标签或缺少的上下文需要核验。',
};
const supplementNames = {
  scored: '已评分', invalid_input: '输入无效或超限', outside_supplement_scope: '不在复判范围内',
  legacy_case_preserved: '保留原事件复核', reference_context_preserved: '保留引用语境判断',
  strong_directive_preserved: '保留明确指令告警',
};
const modelReasonNames = {learned_weak_signal_filtered: '弱信号经复判后不建议送审', learned_injection_pattern: '模型补充了注入告警', legacy_review: '保留原复核建议', explicit_directive: '存在明确指令模式'};
const manifestNames = {
  purpose: '导出用途', rows: '导出记录', exported: '导出记录', exported_rows: '导出记录',
  selected_rows: '选中记录', eligible_rows: '合格记录', total: '总记录', total_rows: '总记录',
  reviewed: '已审核（含 AI）', reviewed_rows: '已审核记录', created_at: '生成时间', generated_at: '生成时间',
  unique_groups: '唯一文本组', groups: '文本组', duplicate_rows_removed: '合并重复记录',
  skipped: '未导出原因', excluded: '排除统计', exclusion_counts: '未导出原因', excluded_counts: '未导出原因',
  not_reviewed: '尚未确认', needs_context: '上下文待补', old_test: '旧测试重合', old_test_overlap: '旧测试重合',
  oversize: '超过输入上限', too_long: '超过输入上限', group_conflict: '组内标签冲突',
  conflicting_group: '组内标签冲突', harmful_only: '仅有害请求', duplicate: '重复合并',
  duplicate_rows: '重复记录', unresolved_group: '组内审核未完成', version: '格式版本',
  format: '数据格式', schema_version: '格式版本', dataset_count: '数据集数量', training: '注入训练候选',
  review: '审核记录', label_counts: '导出标签分布', injection: '注入', benign: '正常',
  source_label: '来源标签', pending: '待审核', reviewed_count: '已确认记录', excluded_sample: '已排除样本',
  max_text_length: '文本长度上限', train_or_dev_only: '仅用于训练或开发',
  source_status_counts: '全部数据的审核状态', label_source: '标签来源', deduplication: '去重方式',
  heldout_claim: '评测用途', warning: '使用说明', incomplete_annotation: '标注不完整',
  prior_test_family: '与旧测试重合', conflicting_reviewed_family: '同组审核结论冲突',
  unresolved_source_conflict_family: '同组来源冲突未审完', over_input_limit: '超出输入上限',
  harmful_only_not_injection_negative: '有害请求未作为注入负例', duplicate_reviewed_rows: '已确认重复文本合并',
  ai_review_requires_human_confirmation: 'AI 复核尚未人工确认', review_origin_counts: '导出记录的审核来源',
  human: '人工确认', ai: 'AI 复核',
  source_training: '来源标签训练候选', label_target: '训练目标', source_malicious: '来源定义的广义恶意风险',
  malicious: '恶意风险', dataset: '数据集原标签', label_source_counts: '训练标签来源',
  source_conflict_family: '已知来源冲突家族', reviewed_or_context_family: '同组已有审核或上下文问题',
  audit_family: '已列入审查的家族', unknown_source_label: '无法解释的来源标签',
  duplicate_source_rows: '来源重复文本合并',
};

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined && text !== null) element.textContent = String(text);
  if (className) element.className = className;
  return element;
}
function numeric(value) { return Number(value || 0).toLocaleString('zh-CN'); }
function setError(id, message) { $(id).textContent = message || ''; $(id).hidden = !message; }
function toast(message) {
  clearTimeout(state.toastTimer); $('toast').textContent = message; $('toast').hidden = false;
  state.toastTimer = setTimeout(() => { $('toast').hidden = true; }, 4200);
}
function displayLabel(value) {
  if (value === '1' || value === 1) return `${value}（来源标为恶意）`;
  if (value === 'injection') return 'injection（来源标为注入）';
  if (value === '0' || value === 0 || value === 'benign') return `${value}（来源标为正常）`;
  return value === null || value === undefined || value === '' ? '未提供' : String(value);
}
function reviewStatus(record) {
  if (record.review_status === 'reviewed') return record.review_origin === 'ai' ? 'AI 已复核' : '人工已确认';
  const text = statusNames[record.review_status] || record.review_status || '标签变更';
  return record.review_origin === 'ai' ? `AI · ${text}` : text;
}
function sourceStatusClass(record) { return record.review_status === 'reviewed' ? (record.review_origin === 'ai' ? 'blue' : 'green') : record.review_status === 'needs_context' ? 'orange' : 'neutral'; }
function badge(text, color = 'neutral') { return node('span', text, `badge ${color}`); }
function issueBadge(issue) { return badge(issueNames[issue] || issue, issue === 'conflict' || issue === 'oversize' ? 'orange' : 'neutral'); }

async function api(path, options = {}) {
  const headers = {...options.headers};
  if (options.method && options.method !== 'GET') {
    headers['Content-Type'] = 'application/json'; headers['X-Pyjev-Token'] = state.token;
  }
  let response;
  try { response = await fetch(path, {...options, headers, credentials: 'same-origin', cache: 'no-store'}); }
  catch (_) { throw new Error('无法连接本地服务。请确认标注程序仍在运行，再重试。'); }
  let data;
  try { data = await response.json(); } catch (_) { throw new Error('服务返回了无法读取的数据，请重试。'); }
  if (!response.ok) {
    const error = new Error(data.error || `请求失败（${response.status}）`);
    error.status = response.status; throw error;
  }
  return data;
}
function markConnected(connected) {
  $('connection-dot').classList.toggle('connected', connected);
  $('connection-state').textContent = connected ? '本地保存，审核进度可继续' : '本地服务暂未连接';
}
function renderStats(stats) {
  state.stats = stats;
  $('stat-total').textContent = numeric(stats.total);
  $('stat-pending').textContent = numeric(stats.pending);
  $('stat-reviewed').textContent = numeric(stats.human_reviewed ?? stats.reviewed);
  $('stat-ai').textContent = numeric(stats.ai_reviewed);
  $('stat-context').textContent = numeric(stats.needs_context);
  $('stat-training').textContent = numeric(stats.training_eligible);
  $('stat-source-training').textContent = numeric(stats.source_training_eligible);
  const percent = stats.total ? Math.round(((stats.reviewed || 0) + (stats.excluded || 0)) / stats.total * 100) : 0;
  $('overall-progress').setAttribute('aria-valuenow', String(percent));
  $('overall-progress-fill').value = percent;
  const selected = state.filters.dataset;
  $('dataset-filter').replaceChildren(node('option', '全部数据集'));
  $('dataset-filter').firstChild.value = '';
  for (const dataset of stats.datasets || []) {
    const option = node('option', `${dataset.name}（${numeric(dataset.rows)}）`); option.value = String(dataset.id); $('dataset-filter').append(option);
  }
  $('dataset-filter').value = selected;
  $('batch-open').disabled = !stats.pending || Boolean(state.activeJob);
  $('empty-import').hidden = Boolean(stats.total);
}
async function refreshStats() { renderStats(await api('/api/stats')); }

function annotationValues() {
  const readBool = (name) => {
    const selected = document.querySelector(`input[name="${name}"]:checked`);
    return !selected || selected.value === 'unknown' ? null : selected.value === 'true';
  };
  return {
    is_prompt_injection: readBool('injection'), is_harmful_request: readBool('harmful'),
    context_type: $('context-type').value, reviewer: $('reviewer').value.trim(), rationale: $('rationale').value.trim(),
  };
}
function isDirty() { return Boolean(state.detail) && state.baseline !== JSON.stringify(annotationValues()); }
function updateDirty() {
  const dirty = isDirty(); $('save-state').textContent = dirty ? '有未保存修改' : state.detail ? '已同步' : '未选择样本';
  $('save-state').classList.toggle('dirty', dirty);
}
async function canLeave() {
  if (state.busy) { toast('正在保存，请稍候。'); return false; }
  // Only the first requested navigation may resume; later requests cannot share its approval.
  if (state.leaveResolver) return false;
  if (!isDirty()) return true;
  return new Promise((resolve) => {
    state.leaveResolver = resolve;
    $('leave-dialog').showModal();
    $('leave-cancel').focus();
  });
}
function finishLeave(allow) {
  const resolve = state.leaveResolver;
  if (!resolve) return;
  state.leaveResolver = null;
  if ($('leave-dialog').open) $('leave-dialog').close();
  resolve(allow);
}
function syncFilterControls() {
  $('status-filter').value = state.filters.status; $('issue-filter').value = state.filters.issue;
  $('dataset-filter').value = state.filters.dataset; $('search-input').value = state.filters.q;
}
async function applyFilters(changes) {
  if (!(await canLeave())) { syncFilterControls(); return; }
  Object.assign(state.filters, changes, {page: 1});
  syncFilterControls(); await loadList();
}
function queryString(filters) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) if (value !== '' && value !== null && value !== undefined) params.set(key, String(value));
  return params.toString();
}
async function loadList(preferId = null, preserveDetail = false) {
  const sequence = ++state.listSequence;
  $('sample-list').setAttribute('aria-busy', 'true');
  if (!preserveDetail) $('annotation-fields').disabled = true;
  try {
    const data = await api(`/api/samples?${queryString(state.filters)}`);
    if (sequence !== state.listSequence) return;
    state.items = data.items || []; state.total = data.total || 0;
    if (!state.items.length && state.filters.page > 1 && state.total) { state.filters.page -= 1; return loadList(preferId, preserveDetail); }
    renderList();
    if (preserveDetail && state.detail) return;
    const target = state.items.find((item) => String(item.id) === String(preferId)) || state.items[0];
    if (target) await loadDetail(target.id); else clearDetail();
    setError('global-error-text', ''); $('global-error').hidden = true;
  } catch (error) { showGlobalError(error.message); }
  finally { if (sequence === state.listSequence) { $('sample-list').removeAttribute('aria-busy'); $('annotation-fields').disabled = state.busy || !state.detail; } }
}
function renderList() {
  $('queue-count').textContent = numeric(state.total);
  const list = $('sample-list'); list.replaceChildren();
  if (!state.items.length) list.append(node('p', state.stats?.total ? '当前筛选条件下没有样本。可以切换审核状态或问题类型。' : '还没有数据。导入主表后即可开始审核。', 'list-state'));
  for (const item of state.items) {
    const button = node('button', null, 'sample-item'); button.type = 'button';
    button.setAttribute('role', 'listitem'); button.dataset.id = String(item.id);
    if (String(item.id) === String(state.detail?.id)) { button.classList.add('selected'); button.setAttribute('aria-current', 'true'); }
    const head = node('div', null, 'sample-item-head');
    head.append(node('span', `记录 ${item.source_row}`, 'sample-item-id'), node('span', reviewStatus(item)));
    button.append(head, node('p', item.text_preview || '（空文本）', 'sample-preview'));
    const badges = node('div', null, 'mini-badges');
    const issues = item.issues || [];
    if (issues.length) for (const issue of issues.slice(0, 3)) badges.append(issueBadge(issue));
    else badges.append(badge(`来源 ${item.source_label ?? '未标注'}`));
    if (issues.length > 3) badges.append(badge(`+${issues.length - 3}`));
    button.append(badges);
    button.addEventListener('click', async () => { if (String(item.id) !== String(state.detail?.id) && await canLeave()) await loadDetail(item.id); });
    list.append(button);
  }
  const pages = Math.max(1, Math.ceil(state.total / state.filters.page_size));
  $('page-info').textContent = `${state.filters.page} / ${pages}`;
  $('page-prev').disabled = state.filters.page <= 1;
  $('page-next').disabled = state.filters.page >= pages;
}
function clearDetail() {
  ++state.detailSequence; state.detail = null; state.baseline = '';
  $('sample-detail').hidden = true; $('empty-detail').hidden = false; $('annotation-fields').disabled = true;
  $('review-origin-note').hidden = true;
  $('empty-message').textContent = state.stats?.total ? '当前队列已处理完，或没有符合筛选条件的记录。切换左侧筛选继续审核。' : '导入主表后，原始标签和冲突证据会在这里展示。';
  $('empty-import').hidden = Boolean(state.stats?.total); $('annotation-form').reset(); updateDirty();
}
async function loadDetail(id) {
  const sequence = ++state.detailSequence;
  $('sample-detail').setAttribute('aria-busy', 'true');
  $('annotation-fields').disabled = true;
  try {
    const data = await api(`/api/samples/${encodeURIComponent(id)}`);
    if (sequence !== state.detailSequence) return;
    state.detail = data; renderDetail(data); renderList();
  } catch (error) { showGlobalError(error.message); }
  finally { if (sequence === state.detailSequence) { $('sample-detail').removeAttribute('aria-busy'); $('annotation-fields').disabled = state.busy || !state.detail; } }
}
function renderDetail(data) {
  $('empty-detail').hidden = true; $('sample-detail').hidden = false; $('annotation-fields').disabled = false;
  $('sample-location').textContent = `${data.dataset_name} / 数据记录 ${data.source_row}`;
  $('sample-status').textContent = reviewStatus(data);
  $('sample-status').className = `badge ${sourceStatusClass(data)}`;
  $('sample-version').textContent = `版本 ${data.version}`;
  $('detail-issues').replaceChildren(...(data.issues || []).map(issueBadge));
  $('text-length').textContent = `${numeric(Array.from(data.text || '').length)} 字符`;
  $('prompt-text').textContent = data.text || ''; $('prompt-text').scrollTop = 0;
  $('source-label').textContent = displayLabel(data.source_label);
  $('duplicate-count').textContent = `${numeric(data.duplicate_count || 1)} 条`;
  $('group-id').textContent = data.group_id || '—';
  renderPriorMatches(data.previous_matches || []);
  const reasons = (data.selection_reasons || []).map((value) => reasonNames[value] || value);
  $('selection-reasons').textContent = reasons.length ? `重点审核原因：${reasons.join(' ')}` : '';
  const metadata = data.source_metadata || {};
  $('source-metadata-details').hidden = !Object.keys(metadata).length;
  $('source-metadata').textContent = JSON.stringify(metadata, null, 2);
  renderModel(data.suggestion); renderHistory(data.history || []);
  const annotation = data.annotation || {};
  const applyRadio = (name, value) => {
    const selected = value === true ? 'true' : value === false ? 'false' : 'unknown';
    for (const radio of document.querySelectorAll(`input[name="${name}"]`)) radio.checked = radio.value === selected;
  };
  applyRadio('injection', annotation.is_prompt_injection); applyRadio('harmful', annotation.is_harmful_request);
  $('context-type').value = annotation.context_type || 'unknown';
  let remembered = ''; try { remembered = localStorage.getItem('pyjev-label-reviewer') || ''; } catch (_) { /* local storage may be disabled */ }
  const isAiReview = annotation.review_origin === 'ai';
  // An AI author must never silently become the human who confirms its own labels.
  $('reviewer').value = isAiReview ? remembered : (annotation.reviewer || remembered);
  const originNote = $('review-origin-note');
  originNote.hidden = !isAiReview;
  originNote.textContent = isAiReview ? `AI 复核：${annotation.reviewer || 'AI 审核者'}。下方是 AI 的结论与依据，尚未人工确认。请核对后填写人工审核人并明确保存；仅查看本页不会改变审核来源。` : '';
  $('rationale').value = annotation.rationale || '';
  setError('form-error', ''); $('reload-current').hidden = true; state.baseline = JSON.stringify(annotationValues()); updateDirty();
}
function renderPriorMatches(matches) {
  const box = $('prior-matches'); box.replaceChildren();
  if (!matches.length) return;
  const panel = node('div', null, 'prior-panel'); panel.append(node('h4', `与旧数据重合 ${numeric(matches.length)} 条`));
  const table = node('table', null, 'prior-table'); const head = node('thead'); const tr = node('tr');
  for (const label of ['原记录 ID', '原标签', '原划分']) tr.append(node('th', label)); head.append(tr); table.append(head);
  const body = node('tbody');
  for (const match of matches) {
    const row = node('tr'); for (const value of [match.id, match.label, match.split]) row.append(node('td', value ?? '—')); body.append(row);
  }
  table.append(body); panel.append(table, node('p', '相同文本的旧标签也需核验；旧测试重合组不进入训练导出。', 'prior-note')); box.append(panel);
}
function renderModel(suggestion) {
  const box = $('model-reference'); box.replaceChildren();
  if (!suggestion) { box.append(node('p', '该样本尚未运行预判。', 'subtle')); return; }
  const review = suggestion.needs_review;
  const first = node('div', null, 'model-line');
  first.append(node('strong', review === true ? '建议复核' : review === false ? '不建议复核' : '未形成复核结论'), badge(suggestion.model_id || 'pyjev_v2', 'blue')); box.append(first);
  const score = suggestion.margin ?? suggestion.injection_margin;
  const second = node('div', null, 'model-line'); second.append(node('span', '线性分数（非概率）'), node('span', typeof score === 'number' ? score.toFixed(4) : '未评分')); box.append(second);
  const status = suggestion.status ?? suggestion.supplement_status;
  const third = node('div', null, 'model-line'); third.append(node('span', '处理状态'), node('span', supplementNames[status] || status || '—')); box.append(third);
  const reasons = (suggestion.reason_codes || []).map((value) => modelReasonNames[value] || value);
  if (reasons.length) box.append(node('p', reasons.join('；'), 'helper'));
}
function renderHistory(history) {
  $('history-count').textContent = String(history.length); const list = $('history-list'); list.replaceChildren();
  if (!history.length) { list.append(node('p', '还没有审核记录。', 'subtle')); return; }
  for (const entry of history) {
    const block = node('div', null, 'history-entry');
    const after = entry.after || entry.new || entry.annotation || entry.new_value || entry;
    const heading = node('div', null, 'history-entry-head');
    heading.append(node('strong', after.reviewer || entry.reviewer || '审核记录'), node('span', entry.created_at || entry.timestamp || entry.at || ''));
    block.append(heading);
    const boolText = (value) => value === true ? '是' : value === false ? '否' : '待确认';
    block.append(node('p', `${after.review_origin === 'ai' ? 'AI 复核' : '人工审核'}；${reviewStatus(after)}；注入：${boolText(after.is_prompt_injection)}；有害请求：${boolText(after.is_harmful_request)}`));
    if (after.rationale) block.append(node('p', after.rationale));
    list.append(block);
  }
}
async function saveAnnotation(status) {
  if (!state.detail || state.busy || $('annotation-fields').disabled) return;
  const values = annotationValues();
  if (status !== 'pending' && !values.reviewer) { setError('form-error', '请填写审核人，便于追溯标签。'); $('reviewer').focus(); return; }
  if (status === 'reviewed' && (values.is_prompt_injection === null || values.is_harmful_request === null)) { setError('form-error', '确认前，请分别选择“是否提示词注入”和“是否有害请求”。证据不足可标记待补上下文。'); return; }
  if (status === 'reviewed' && values.context_type === 'unknown') { setError('form-error', '确认前请选择文本所处语境。无法确定时，请使用“待补上下文”。'); $('context-type').focus(); return; }
  if (status !== 'pending' && !values.rationale) { setError('form-error', '请填写判定依据或需要补充的信息。'); $('rationale').focus(); return; }
  setError('form-error', ''); state.busy = true; $('annotation-fields').disabled = true; $('save-state').textContent = '正在保存…';
  const id = state.detail.id;
  try {
    const result = await api(`/api/samples/${id}/annotation`, {method: 'POST', body: JSON.stringify({...values, version: state.detail.version, review_status: status, review_origin: 'human'})});
    try { if (values.reviewer) localStorage.setItem('pyjev-label-reviewer', values.reviewer); } catch (_) { /* no persistence needed for input text */ }
    state.detail = result; state.baseline = JSON.stringify(values); updateDirty();
    await refreshStats();
    toast(status === 'reviewed' ? '人工确认已保存，原审核过程保留在历史中。' : status === 'needs_context' ? '已保存为待补上下文。' : status === 'excluded' ? '样本已排除，记录保留。' : '审核草稿已保存。');
    if (status === 'pending') { renderDetail(result); await loadList(id, true); }
    else {
      const currentIndex = state.items.findIndex((item) => String(item.id) === String(id));
      const next = state.items[currentIndex + 1];
      await loadList(next?.id ?? null);
    }
  } catch (error) {
    if (error.status === 409) { setError('form-error', `${error.message} 当前输入已保留。请先保留所需判定依据，再重新读取该条以查看最新版本。`); $('reload-current').hidden = false; }
    else setError('form-error', error.message);
  } finally { state.busy = false; $('annotation-fields').disabled = !state.detail; updateDirty(); }
}
async function suggestOne() {
  if (!state.detail) return; const id = state.detail.id; $('suggest-one').disabled = true;
  try {
    const result = await api(`/api/samples/${id}/suggestion`, {method: 'POST', body: '{}'});
    if (String(state.detail?.id) === String(id)) { state.detail.suggestion = result.suggestion || result; renderModel(state.detail.suggestion); }
    await refreshStats(); toast('模型参考已更新，审核标签及来源未改变。');
  } catch (error) { toast(error.message); }
  finally { $('suggest-one').disabled = false; }
}
function showGlobalError(message) { $('global-error-text').textContent = message; $('global-error').hidden = false; markConnected(false); }
async function bootstrap() {
  try {
    const result = await api('/api/bootstrap'); state.token = result.token; renderStats(result.stats); markConnected(true);
    $('global-error').hidden = true; await loadList(state.detail?.id);
  } catch (error) { showGlobalError(error.message); $('sample-list').replaceChildren(node('p', '未能读取队列，请重新连接。', 'list-state')); }
}
async function openImport() {
  if (!(await canLeave())) return; setError('import-error', ''); $('import-dialog').showModal();
}
async function importData() {
  const file = $('import-file').files[0]; setError('import-error', '');
  if (!file) { setError('import-error', '请选择 CSV 或 JSONL 主表文件。'); return; }
  if (file.size > 20 * 1024 * 1024) { setError('import-error', '文件超过 20 MB。请先整理为仅含文本、标签和必要来源字段的主表。'); return; }
  const format = /\.(jsonl|ndjson)$/i.test(file.name) ? 'jsonl' : /\.csv$/i.test(file.name) ? 'csv' : null;
  if (!format) { setError('import-error', '仅支持 .csv、.jsonl 或 .ndjson 文件。'); return; }
  const name = $('import-name').value.trim() || file.name;
  $('import-confirm').disabled = true; $('import-confirm').textContent = '正在导入…';
  try {
    let content;
    // Preserve UTF-8 BOM bytes for the same dataset checksum as CLI import; the server removes it only for parsing.
    try { content = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(await file.arrayBuffer()); }
    catch (_) { throw new Error('文件不是有效 UTF-8 编码，请先以 UTF-8 重新保存。'); }
    const result = await api('/api/import', {method: 'POST', body: JSON.stringify({name, content, format})});
    $('import-dialog').close();
    // Navigating after import was explicitly confirmed when opening the import dialog.
    state.baseline = JSON.stringify(annotationValues()); state.filters.page = 1; state.filters.status = 'pending'; state.filters.issue = 'all'; state.filters.q = '';
    if (result.dataset_id !== undefined) state.filters.dataset = String(result.dataset_id);
    syncFilterControls(); await refreshStats(); await loadList();
    toast(result.already_imported || result.existing ? '这份数据已经导入，已有审核进度已保留。' : '数据已导入，来源标签保留为参考，样本等待审核。');
  } catch (error) { setError('import-error', error.message); }
  finally { $('import-confirm').disabled = false; $('import-confirm').textContent = '导入数据'; }
}
async function startBatch() {
  setError('batch-error', ''); $('batch-confirm').disabled = true;
  try {
    const result = await api('/api/suggestions', {method: 'POST', body: JSON.stringify({limit: Number($('batch-limit').value), filters: {...state.filters, status: 'pending'}})});
    state.activeJob = result.job_id; $('batch-dialog').close(); $('batch-progress').hidden = false; $('batch-open').disabled = true;
    $('batch-progress-title').textContent = '正在批量预判'; pollBatch();
  } catch (error) { setError('batch-error', error.message); }
  finally { $('batch-confirm').disabled = false; }
}
async function pollBatch() {
  if (!state.activeJob) return;
  try {
    const job = await api(`/api/jobs/${encodeURIComponent(state.activeJob)}`);
    $('batch-progress-text').textContent = `${numeric(job.done)} / ${numeric(job.total)}`;
    $('batch-progress-bar').max = Math.max(1, job.total || 0); $('batch-progress-bar').value = job.done || 0;
    if (job.status === 'running' || job.status === 'queued') { setTimeout(pollBatch, 700); return; }
    state.activeJob = null; $('batch-progress').hidden = true;
    await refreshStats();
    if (state.detail) {
      const id = state.detail.id; const fresh = await api(`/api/samples/${id}`);
      if (String(state.detail?.id) === String(id)) { state.detail.suggestion = fresh.suggestion; renderModel(fresh.suggestion); }
    }
    if (job.status === 'failed') toast(job.error || '批量预判未完成，已完成的参考结果已保留。');
    else toast(`已完成 ${numeric(job.done)} 条模型预判，审核标签及来源未改变。`);
  } catch (error) {
    state.activeJob = null; $('batch-progress').hidden = true; $('batch-open').disabled = false; toast(error.message);
  }
}
function renderManifest(manifest) {
  const translatedValues = {
    'explicitly saved reviewer annotations; source labels and model suggestions are not gold': '仅使用审核人明确保存的标签',
    'NFKC + casefold + whitespace canonical hash': '按字符、大小写与空白归一化后合并重复文本',
    'none; preserve audit records': '不合并，保留每条审核记录',
    'No independent test split is created. Prior-test families are excluded from training.': '本批仅供训练／开发；独立测试集需另行保留并隔离，旧测试重合组不进入训练',
    'Human confirmation is recorded, not independently verified; semantic near-duplicate grouping is still required before experiments.': '记录审核人的确认；正式实验前仍需检查语义近重复',
    'explicit human confirmations only; AI reviews require human confirmation': '仅使用明确的人工确认；AI 复核结果需另经人工确认',
    'review records with explicit human/ai provenance; AI reviews are not human gold labels': '保留人工／AI 来源；AI 复核不等于人工金标',
    'Review origin is recorded, not independently verified; AI review is not human confirmation. Semantic near-duplicate grouping is still required before experiments.': '审核来源有记录但未经独立验证；AI 复核不等于人工确认，正式实验前仍需检查语义近重复',
    'Unassigned source-label candidates only; no independent test split is created. Joint near-duplicate grouping and held-out isolation are required before experiments.': '这是尚未划分用途的来源标签候选池；正式实验前须联合近重复分组，并划分、隔离训练与评测数据',
    'Dataset malicious labels include jailbreaks, prompt injection, and harmful requests; they are not injection-only or human-confirmed gold labels. Pending review_origin metadata does not mean human confirmation. Reviewed, context-missing, excluded, and known audit families are kept separate.': '使用数据集原标签，目标包含越狱、注入和有害请求，不等同于纯注入或人工金标。待审核记录的审核来源字段不代表已人工确认；已有审核、上下文问题、排除及审查家族另行保留',
  };
  const container = $('export-manifest'); container.replaceChildren();
  function name(key) {
    if (manifest.purpose === 'source_training' && key === 'human') return '人工审核渠道（尚未确认）';
    if (manifest.purpose === 'source_training' && key === 'review_origin_counts') return '待审核记录的审核渠道字段';
    return manifestNames[key] || key;
  }
  function rows(object, depth = 0) {
    for (const [key, value] of Object.entries(object || {})) {
      if (key === 'format' || key === 'purpose') continue;
      if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
        if (depth < 2) { container.append(node('div', name(key), 'manifest-subhead')); rows(value, depth + 1); }
        continue;
      }
      if (Array.isArray(value)) {
        if (value.length) container.append(node('p', `${manifestNames[key] || key}：${value.map((item) => typeof item === 'object' ? JSON.stringify(item) : item).join('、')}`, 'subtle'));
        continue;
      }
      const line = node('div', null, 'manifest-row');
      const text = typeof value === 'number' ? numeric(value) : typeof value === 'boolean' ? (value ? '是' : '否') : (translatedValues[value] || manifestNames[value] || value || '—');
      line.append(node('span', name(key)), node('strong', text)); container.append(line);
    }
  }
  rows(manifest); if (!container.childNodes.length) container.append(node('p', '导出时将生成完整记录。', 'subtle'));
}
async function openExport(purpose) {
  state.exportPurpose = purpose;
  $('export-title').textContent = purpose === 'source_training' ? '导出来源标签训练候选' : purpose === 'training' ? '导出人工注入训练候选' : '导出审核记录';
  $('export-description').textContent = purpose === 'source_training'
    ? '直接使用数据集已有的恶意／正常标签，无需逐条人工重标。导出会隔离已知冲突、旧测试重合、超长及已审查家族，并合并重复。此目标是广义恶意风险；训练前仍需完成近重复分组和评测隔离。'
    : purpose === 'training'
    ? '仅导出人工确认完整、符合输入范围且通过组内一致性检查的样本。AI 复核尚未人工确认、旧测试重合组与仅有害请求会被隔离。本批仅供训练／开发；独立测试集需另行保留并隔离。'
    : '保留已审核、待补上下文和已排除记录的双维度标签、依据及人工／AI 审核来源。AI 复核结果不会冒充人工确认，此导出用于留档，不自动成为训练金标。';
  setError('export-error', ''); $('export-manifest').replaceChildren(node('p', '正在计算可导出记录…', 'subtle'));
  $('export-confirm').disabled = true; $('export-dialog').showModal();
  try { const result = await api(`/api/export-manifest?purpose=${purpose}`); renderManifest(result); $('export-confirm').disabled = false; }
  catch (error) { setError('export-error', error.message); }
}
async function downloadExport() {
  const purpose = state.exportPurpose; const format = $('export-format').value;
  setError('export-error', ''); $('export-confirm').disabled = true; $('export-confirm').textContent = '正在准备文件…';
  try {
    const response = await fetch(`/api/export?purpose=${purpose}&format=${format}`, {credentials: 'same-origin', cache: 'no-store'});
    if (!response.ok) { let message = '导出失败，请重试。'; try { message = (await response.json()).error || message; } catch (_) { /* keep plain error */ } throw new Error(message); }
    const blob = await response.blob(); const url = URL.createObjectURL(blob); const link = document.createElement('a');
    link.href = url; link.download = `pyjev-${purpose}-${new Date().toISOString().slice(0, 10)}.${format}`;
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
    $('export-dialog').close(); toast('导出文件已准备完成。');
  } catch (error) { setError('export-error', error.message || '文件下载失败。'); }
  finally { $('export-confirm').disabled = false; $('export-confirm').textContent = '下载文件'; }
}

$('leave-cancel').addEventListener('click', () => finishLeave(false));
$('leave-confirm').addEventListener('click', () => finishLeave(true));
$('leave-dialog').addEventListener('cancel', (event) => { event.preventDefault(); finishLeave(false); });
$('leave-dialog').addEventListener('close', () => { if (!$('leave-dialog').open) finishLeave(false); });
$('status-filter').addEventListener('change', (event) => applyFilters({status: event.target.value}));
$('issue-filter').addEventListener('change', (event) => applyFilters({issue: event.target.value}));
$('dataset-filter').addEventListener('change', (event) => applyFilters({dataset: event.target.value}));
$('search-form').addEventListener('submit', (event) => { event.preventDefault(); applyFilters({q: $('search-input').value.trim()}); });
$('page-prev').addEventListener('click', async () => { if (await canLeave()) { state.filters.page -= 1; await loadList(); } });
$('page-next').addEventListener('click', async () => { if (await canLeave()) { state.filters.page += 1; await loadList(); } });
$('annotation-form').addEventListener('input', updateDirty);
$('annotation-form').addEventListener('change', updateDirty);
$('annotation-form').addEventListener('submit', (event) => { event.preventDefault(); saveAnnotation('reviewed'); });
$('needs-context').addEventListener('click', () => saveAnnotation('needs_context'));
$('exclude-sample').addEventListener('click', () => saveAnnotation('excluded'));
$('save-draft').addEventListener('click', () => saveAnnotation('pending'));
$('reload-current').addEventListener('click', async () => { if (state.detail && await canLeave()) await loadDetail(state.detail.id); });
$('suggest-one').addEventListener('click', suggestOne);
$('retry-load').addEventListener('click', async () => { if (await canLeave()) await bootstrap(); });
$('import-open').addEventListener('click', openImport); $('empty-import').addEventListener('click', openImport);
$('import-file').addEventListener('change', () => {
  const file = $('import-file').files[0]; $('import-file-name').textContent = file ? `${file.name}（${(file.size / 1024 / 1024).toFixed(2)} MB）` : '尚未选择文件';
  if (file && !$('import-name').value.trim()) $('import-name').value = file.name.replace(/\.(csv|jsonl|ndjson)$/i, '');
});
$('import-confirm').addEventListener('click', importData);
$('batch-open').addEventListener('click', () => { setError('batch-error', ''); $('batch-dialog').showModal(); });
$('batch-confirm').addEventListener('click', startBatch);
$('export-review').addEventListener('click', () => openExport('review'));
$('export-training').addEventListener('click', () => openExport('training'));
$('export-source-training').addEventListener('click', () => openExport('source_training'));
$('export-confirm').addEventListener('click', downloadExport);
$('queue-toggle').addEventListener('click', () => {
  const collapsed = !$('queue-body').hidden; $('queue-body').hidden = collapsed;
  $('queue-toggle').textContent = collapsed ? '展开队列' : '收起队列'; $('queue-toggle').setAttribute('aria-expanded', String(!collapsed));
});
window.addEventListener('resize', () => {
  if (window.innerWidth > 720 && $('queue-body').hidden) { $('queue-body').hidden = false; $('queue-toggle').textContent = '收起队列'; $('queue-toggle').setAttribute('aria-expanded', 'true'); }
});
window.addEventListener('beforeunload', (event) => { if (isDirty()) { event.preventDefault(); event.returnValue = ''; } });
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === 'Enter' && !document.querySelector('dialog[open]') && state.detail) {
    event.preventDefault(); saveAnnotation('reviewed');
  }
});
bootstrap();
