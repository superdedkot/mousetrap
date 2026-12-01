'use strict';

const el = id => document.getElementById(id);
const node = (tag, text) => Object.assign(document.createElement(tag), {textContent: text});
const date = seconds => new Date(seconds * 1000).toLocaleString('ru-RU');
const call = (method, args = {}) => window.astra.callBackend(method, args);
let refreshing = false;
let eventKey = '';

for (const name of ['load', 'audit']) {
  el(`show-${name}`).onclick = () => {
    for (const tab of ['load', 'audit']) {
      el(tab).hidden = tab !== name;
      el(`show-${tab}`).setAttribute('aria-pressed', tab === name);
    }
  };
}

async function action(button, method, args, success) {
  const status = el('action');
  button.disabled = true;
  status.textContent = 'Выполняется…';
  try {
    const result = await call(method, args);
    status.textContent = result.error || success;
    await refresh();
  } catch (error) {
    status.textContent = String(error);
  } finally {
    button.disabled = false;
  }
}

el('probe').onclick = () => action(el('probe'), 'self_check', {}, 'Самопроверка запрошена. Статус обновится после чтения журнала Windows.');
el('enable').onclick = () => action(el('enable'), 'enable_bait', {}, 'Подтверди запрос Windows, если он появится.');
el('disable').onclick = () => action(el('disable'), 'disable_bait', {}, 'Сбор остановлен. Настройки аудита Windows не сброшены.');
el('defender').onclick = () => action(el('defender'), 'open_defender', {}, 'Открыта «Безопасность Windows». Проверку и действия выбираешь там.');

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const d = await call('snapshot');
    el('connection').textContent = d.unsupported || d.sample_error || (d.last_sample ? `Последний замер: ${date(d.last_sample)}` : 'Ожидание первого замера…');
    if (d.unsupported) return;
    el('gpu').textContent = d.gpu_error ? `Данные GPU недоступны: ${d.gpu_error}` : `Адаптеры: ${d.labels.join(', ') || 'названия пока недоступны'}`;
    const observing = d.audit_state === 'on';
    const starting = d.audit_state === 'starting';
    if (d.helper_error && el('action').textContent === 'Подтверди запрос Windows, если он появится.') el('action').textContent = '';
    el('enable').hidden = observing || starting;
    el('disable').hidden = !observing;
    el('probe').hidden = !observing;
    const auditError = d.bait_error || d.helper_error || d.audit_error;
    el('audit-state').dataset.tone = auditError ? 'error' : d.verified ? 'ready' : starting || observing ? 'pending' : 'idle';
    el('audit-state').textContent = auditError || (starting
      ? 'Запускается помощник Windows…'
      : d.verified ? `Приманка работает. Самопроверка: ${date(d.probe)}`
      : observing ? 'Наблюдение не подтверждено. Ожидаем тестовое событие Windows…' : 'Приманка выключена.');
    el('bait').textContent = d.bait;
    el('loads').replaceChildren(...d.load.map(row => {
      const tr = document.createElement('tr');
      tr.append(node('td', `${date(row.first)} — ${new Date(row.last * 1000).toLocaleTimeString('ru-RU')}`));
      const info = node('td');
      info.append(node('strong', row.name || 'Источник не определён'), Object.assign(node('div', `PID ${row.pid}`), {className: 'detail'}));
      if (row.path) info.append(Object.assign(node('div', row.path), {className: 'detail'}));
      const peak = node('td');
      peak.append(Object.assign(node('span', `${Math.round(row.peak)}%`), {className: 'peak'}));
      tr.append(info, node('td', row.kind === 'CPU' ? 'CPU' : `${row.adapter} · ${row.engine}`), peak);
      return tr;
    }));
    el('load-empty').hidden = d.load.length > 0;
    const key = JSON.stringify(d.audit);
    if (key !== eventKey) {
      eventKey = key;
      el('events').replaceChildren(...d.audit.map(e => {
        const card = document.createElement('article');
        const ops = {read: 'чтение', write: 'запись', append: 'добавление', delete: 'удаление'};
        card.append(node('strong', `${date(e.at)} · ${e.op.split('+').map(op => ops[op] || op).join(', ')} · PID ${e.pid}`), node('p', e.path || 'Путь неизвестен'));
        if (e.signature) card.append(node('p', `Подпись: ${e.signature} · ${e.publisher || 'издатель не определён'}`), node('p', `SHA-256: ${e.sha256}`));
        if (e.path) {
          const inspect = node('button', 'Проверить подпись и SHA‑256');
          inspect.onclick = () => action(inspect, 'inspect_file', {id: e.id, at: e.at}, 'Данные текущего файла сохранены. Это не результат антивирусной проверки.');
          card.append(inspect);
        }
        return card;
      }));
    }
    el('audit-empty').hidden = d.audit.length > 0 || !d.verified || !!d.audit_error || !!d.bait_error;
  } catch (error) {
    el('connection').textContent = `Связь с плагином: ${error}`;
  } finally {
    refreshing = false;
  }
}

refresh();
setInterval(() => { if (!document.hidden) refresh(); }, 4000);