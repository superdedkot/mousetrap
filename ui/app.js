'use strict';

const el = id => document.getElementById(id);
const node = (tag, text) => Object.assign(document.createElement(tag), {textContent: text});
const date = seconds => new Date(seconds * 1000).toLocaleString('ru-RU');
const call = (method, args = {}) => window.astra.callBackend(method, args);
let refreshing = false;
let eventKey = '';
let savingSound = false;
let selectedSound = 0;
let soundRevision = 0;
let savingVoice = false;
let voiceRevision = 0;
el('voice-alert').onchange = async (event) => {
  const checkbox = event.target;
  const enabled = checkbox.checked;
  ++voiceRevision;
  savingVoice = checkbox.disabled = true;
  try {
    const result = await call('set_voice', {enabled});
    if (result.error) throw new Error(result.error);
    checkbox.checked = result.enabled;
    el('action').textContent = 'Настройка голоса сохранена.';
  } catch (error) {
    checkbox.checked = !enabled;
    el('action').textContent = String(error);
  } finally {
    savingVoice = checkbox.disabled = false;
  }
};
el('audit-sound').onchange = async (event) => {
  const select = event.target;
  const choice = Number(select.value);
  ++soundRevision;
  savingSound = select.disabled = el('preview-sound').disabled = true;
  try {
    const result = await call('set_sound', {choice});
    if (result.error) throw new Error(result.error);
    selectedSound = result.choice;
    el('action').textContent = choice ? 'Звук сохранён.' : 'Звуковые уведомления выключены.';
  } catch (error) {
    el('action').textContent = String(error);
  } finally {
    select.value = String(selectedSound);
    savingSound = select.disabled = false;
    el('preview-sound').disabled = !selectedSound;
  }
};
function filterEvents() {
  const needle = el('audit-filter').value.trim().toLocaleLowerCase();
  const target = el('audit-target').value;
  const hideTests = el('hide-tests').checked;
  const restricted = Boolean(target || hideTests);
  el('audit-summary').hidden = restricted;
  for (const card of el('audit-summary').children) card.hidden = !card.dataset.path.includes(needle);
  const events = [...el('events').children];
  for (const card of events) {
    card.hidden = !card.dataset.path.includes(needle) || Boolean(target && card.dataset.bait !== target) || (hideTests && card.dataset.test === '1');
  }
  const visible = events.filter(card => !card.hidden).length;
  el('filter-count').textContent = needle || restricted ? `Совпадений среди последних ${events.length} записей: ${visible}.` : '';
  el('filter-empty').hidden = !(needle || restricted) || visible > 0;
}
el('audit-filter').addEventListener('input', filterEvents);
el('audit-target').addEventListener('change', filterEvents);
el('hide-tests').addEventListener('change', filterEvents);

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
let requestingTest = false;
const baitNames = {accounts: 'Экспорт аккаунтов', backup: 'Файл восстановления'};
let baitStates = {};
function updateTestButton() {
  el('test-bait').disabled = requestingTest || !baitStates[el('bait-target').value]?.verified;
}
el('bait-target').onchange = updateTestButton;
el('test-bait').onclick = async () => {
  requestingTest = el('test-bait').disabled = true;
  try {
    const result = await call('test_bait', {bait: el('bait-target').value});
    el('action').textContent = result.error || '';
  } catch (error) {
    el('action').textContent = String(error);
  } finally {
    requestingTest = false;
    await refresh();
  }
};
el('enable').onclick = () => action(el('enable'), 'enable_bait', {}, 'Подтверди запрос Windows, если он появится.');
el('disable').onclick = () => action(el('disable'), 'disable_bait', {}, 'Сбор остановлен. Настройки аудита Windows не сброшены.');
el('defender').onclick = () => action(el('defender'), 'open_defender', {}, 'Открыта «Безопасность Windows». Проверку и действия выбираешь там.');
el('preview-sound').onclick = async () => {
  try {
    const result = await call('preview_sound');
    el('action').textContent = result.error || '';
    if (!result.error) await refresh();
  } catch (error) {
    el('action').textContent = String(error);
  }
};

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  const revision = soundRevision;
  const voiceVersion = voiceRevision;
  try {
    const d = await call('snapshot');
    el('connection').textContent = d.unsupported || d.sample_error || (d.last_sample ? `Последний замер: ${date(d.last_sample)}` : 'Ожидание первого замера…');
    if (d.unsupported) return;
    const soundLabel = {off: 'звук выключен', cooldown: 'пропущен: ещё не прошло 30 секунд', busy: 'пропущен: уже играет другой сигнал', playing: 'воспроизводится…', completed: 'воспроизведение завершено', error: 'не удалось воспроизвести звук'};
    for (const [id, sound, label] of [['sound-status', d.sound_status, 'Последний автосигнал'], ['preview-status', d.preview_status, 'Прослушивание']]) {
      const status = el(id);
      const duration = sound?.duration == null ? '' : ` (${sound.duration.toFixed(1)} с)`;
      const text = sound ? `${label} (${date(sound.at)}): ${soundLabel[sound.state]}${duration}${sound.error ? ` — ${sound.error}` : ''}` : '';
      if (status.textContent !== text) status.textContent = text;
      status.hidden = !sound;
    }
    if (!savingSound && revision === soundRevision) {
      selectedSound = d.sound_choice ?? 0;
      el('audit-sound').value = String(selectedSound);
      el('audit-sound').disabled = false;
      el('preview-sound').disabled = !selectedSound;
    }
    if (!savingVoice && voiceVersion === voiceRevision) {
      el('voice-alert').checked = Boolean(d.voice_enabled);
      el('voice-alert').disabled = false;
    }
    el('gpu').textContent = d.gpu_error ? `Данные GPU недоступны: ${d.gpu_error}` : `Адаптеры: ${d.labels.join(', ') || 'названия пока недоступны'}`;
    const observing = d.audit_state === 'on';
    const starting = d.audit_state === 'starting';
    if (d.helper_error && el('action').textContent === 'Подтверди запрос Windows, если он появится.') el('action').textContent = '';
    el('enable').hidden = observing || starting;
    el('disable').hidden = !observing && !starting;
    el('probe').hidden = !observing;
    const test = d.test_status;
    baitStates = test?.state === 'pending' ? {} : d.baits;
    el('test-bait').hidden = !observing;
    el('bait-selection').hidden = !observing;
    updateTestButton();
    const testResult = el('bait-test-status');
    const testText = !test ? '' : test.state === 'passed'
      ? `Тест пройден: ${baitNames[test.bait]} · ${date(test.at)} · PID ${test.pid}.`
      : test.state === 'error' ? test.error : 'Тест запущен. Ждём запись о чтении; может прозвучать выбранный сигнал.';
    if (testResult.textContent !== testText) testResult.textContent = testText;
    testResult.hidden = !testText;
    const auditError = d.bait_error || d.helper_error || d.audit_error;
    el('audit-state').dataset.tone = auditError ? 'error' : d.verified ? 'ready' : starting || observing ? 'pending' : 'idle';
    el('audit-state').textContent = auditError || (starting
      ? 'Запускается помощник Windows…'
      : d.verified ? 'Обе приманки работают.'
      : observing ? 'Наблюдение подтверждено не для всех приманок.' : 'Приманки выключены. Наблюдение не ведётся.');
    const session = d.audit_session;
    const previous = d.audit_history.find(row => row.id !== session.id);
    const gap = session.interruption || (previous && {at: previous.ended, reason: previous.reason, last_received: previous.last_received});
    const reasons = {stopped: 'остановлено вручную', disconnected: 'потеряна связь с помощником', shutdown: 'плагин штатно завершил работу'};
    const received = session.last_received == null ? '' : `Последний ответ Windows: ${date(session.last_received)}.`;
    const sessionText = observing ? `Наблюдение с ${date(session.since)}. ${received}` : '';
    const gapText = !gap ? '' : gap.at == null
      ? `Последний ответ Windows в предыдущем сеансе: ${date(gap.last_received)}. Дальше наблюдение не подтверждено; точное время остановки неизвестно.`
      : `${observing ? 'Предыдущий сеанс прерван' : 'Наблюдение прервано'} в ${date(gap.at)}: ${reasons[gap.reason]}. Последний ответ перед перерывом: ${date(gap.last_received)}. События за время перерыва могли быть пропущены.`;
    const historyError = session.history_error ? `Не удалось сохранить историю сеанса: ${session.history_error}` : '';
    for (const [id, text] of [['audit-session', sessionText], ['audit-interruption', gapText], ['audit-history-error', historyError]]) {
      const status = el(id);
      if (status.textContent !== text) status.textContent = text;
      status.hidden = !text;
    }
    const historyRows = d.audit_history.map(row => {
      const end = row.id === session.id ? 'текущий сеанс' : row.ended == null
        ? 'точное время остановки неизвестно' : `${date(row.ended)} — ${reasons[row.reason]}`;
      return `Начало: ${date(row.started)} · Последний ответ: ${date(row.last_received)} · ${end}`;
    });
    const historyList = el('audit-history-list');
    el('audit-history').hidden = !historyRows.length;
    if (Array.from(historyList.children, item => item.textContent).join('\n') !== historyRows.join('\n')) {
      historyList.replaceChildren(...historyRows.map(text => node('li', text)));
    }
    const baitRows = Object.entries(d.baits).map(([key, bait]) =>
      `${baitNames[key]} — ${bait.error || (bait.verified ? `проверено ${date(bait.probe)}` : observing ? 'нет свежего подтверждения' : 'наблюдение не ведётся')} · ${bait.path}`);
    const baitStatus = el('bait-status');
    if (Array.from(baitStatus.children, p => p.textContent).join('\n') !== baitRows.join('\n')) {
      baitStatus.replaceChildren(...baitRows.map(text => node('p', text)));
    }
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
    const summary = d.audit_summary || [];
    el('audit-count').textContent = `Событий в журнале: ${d.audit_count ?? d.audit.length}. Показаны последние ${d.audit.length}.`;
    el('audit-summary').replaceChildren(...summary.map(row => {
      const card = document.createElement('article');
      card.dataset.path = (row.path || '').toLocaleLowerCase();
      card.append(node('strong', `${row.count} событий · ${row.path || 'Путь неизвестен'}`),
        node('p', `Первое: ${date(row.first)} · последнее: ${date(row.last)}`));
      return card;
    }));
    const key = JSON.stringify(d.audit);
    if (key !== eventKey) {
      eventKey = key;
      el('events').replaceChildren(...d.audit.map(e => {
        const card = document.createElement('article');
        card.dataset.path = (e.path || '').toLocaleLowerCase();
        card.dataset.bait = e.bait || 'legacy';
        card.dataset.test = e.test ? '1' : '0';
        const ops = {read: 'чтение', write: 'запись', append: 'добавление', delete: 'удаление'};
        const operation = e.op.split('+').map(op => ops[op] || op).join(', ');
        card.append(node('strong', `${date(e.at)} · ${operation} · PID ${e.pid}`), node('p', e.path || 'Путь неизвестен'));
        card.append(node('p', `${e.test ? 'Тестовое чтение · ' : ''}${baitNames[e.bait] || 'Приманка прежней версии'}`));
        if (e.signature) card.append(node('p', `Подпись файла на момент проверки: ${e.signature} · ${e.publisher || 'издатель не определён'}`), node('p', `SHA-256: ${e.sha256}`));
        const copy = node('button', 'Скопировать сведения');
        copy.onclick = async () => {
          const text = [`Время: ${date(e.at)}`, `Приманка: ${baitNames[e.bait] || 'Прежняя версия'}`, `Тест: ${e.test ? 'да' : 'нет'}`, `Операция: ${operation}`, `PID: ${e.pid}`, `Путь: ${e.path || 'неизвестен'}`, `Подпись при проверке: ${e.signature || 'нет данных'}`, `Издатель: ${e.publisher || 'нет данных'}`, `SHA-256: ${e.sha256 || 'нет данных'}`].join('\n');
          try {
            await navigator.clipboard.writeText(text);
            el('copy-status').textContent = 'Сведения скопированы.';
          } catch (_) {
            el('copy-status').textContent = 'Буфер обмена недоступен. Сведения можно выделить в карточке вручную.';
          }
        };
        card.append(copy);
        if (e.path) {
          const inspect = node('button', 'Проверить подпись и SHA‑256');
          inspect.onclick = () => action(inspect, 'inspect_file', {id: e.id, at: e.at}, 'Данные текущего файла сохранены. Это не результат антивирусной проверки.');
          card.append(inspect);
        }
        return card;
      }));
    }
    el('audit-empty').hidden = d.audit.length > 0 || !d.verified || !!d.audit_error || !!d.bait_error;
    filterEvents();
  } catch (error) {
    el('connection').textContent = `Связь с плагином: ${error}`;
  } finally {
    refreshing = false;
  }
}

// The bridge's basic theme event does not initialize the full appearance environment.
// Loading the host Kit requests it and keeps material/palette updates subscribed.
window.astra?.loadUi?.({apiVersion: 1}).catch(error => {
  console.warn('Не удалось загрузить оформление Astra:', error);
});
refresh();
setInterval(() => { if (!document.hidden) refresh(); }, 4000);