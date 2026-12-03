import { array, checkHash, date, description, id, indexed, must, number, object, options } from './values.js';

const STATES = ['active', 'stopped'];
const SIGNALS = ['delivered', 'blocked', 'no-response'];

function port(raw) {
  return number(raw, 1, 65535);
}

function gate(raw) {
  object(raw, ['device', 'port']);
  return { device: id(raw.device), port: port(raw.port) };
}

function session(raw) {
  object(raw, ['id', 'client', 'server', 'port', 'establishedAt', 'state'], ['note', 'lastSeen']);
  const client = id(raw.client);
  const server = id(raw.server);
  must(client !== server, 'same_endpoint', '会话必须连接不同端点');
  const state = options(raw.state, STATES);
  const note = raw.note === undefined ? null : description(raw.note);
  must(state !== 'stopped' || note !== null, 'missing_stop_note', '停止指令需要登记依据');
  const established = date(raw.establishedAt);
  const lastSeen = raw.lastSeen === undefined ? null : date(raw.lastSeen);
  must(lastSeen === null || lastSeen >= established, 'invalid_time', '最近到达时间早于建立时间');
  return {
    id: id(raw.id),
    client,
    server,
    port: port(raw.port),
    state,
    note,
    establishedAt: raw.establishedAt,
    establishedMillis: established,
    lastSeen,
    lastSeenMillis: lastSeen
  };
}

export function sessionKey(item) {
  return `${item.client}/${item.server}/tcp/${item.port}`;
}

export function closureDocument(raw) {
  object(raw, ['id', 'base', 'reason', 'gate', 'effectiveAt', 'deadline', 'sessions']);
  const effective = date(raw.effectiveAt);
  const deadline = date(raw.deadline);
  must(effective <= deadline, 'bad_closure_window', '生效时间不能晚于截止时间');
  const sessions = array(raw.sessions, 500, session);
  indexed(sessions);
  indexed(sessions, sessionKey);
  for (const item of sessions) {
    must(item.establishedMillis <= effective, 'established_after_effective',
      `会话 ${item.id} 在停用新会话之后才建立`);
  }
  return {
    id: id(raw.id),
    base: checkHash(raw.base),
    reason: description(raw.reason),
    gate: gate(raw.gate),
    effectiveAt: raw.effectiveAt,
    effectiveMillis: effective,
    deadline: raw.deadline,
    deadlineMillis: deadline,
    sessions
  };
}

function record(raw) {
  object(raw, ['id', 'from', 'to', 'protocol', 'port', 'signal', 'observedAt'], ['device', 'note', 'session']);
  date(raw.observedAt);
  const signal = options(raw.signal, SIGNALS);
  must((signal === 'blocked') === (raw.device !== undefined), 'incomplete_observation',
    '只有确定记录到显式阻断时才填写观察节点');
  const session = raw.session === undefined ? null : id(raw.session);
  must(session !== null || (raw.device !== undefined && raw.note !== undefined),
    'missing_attempt_reason', '未登记会话的尝试需登记观察节点和来源说明');
  return {
    id: id(raw.id),
    from: id(raw.from),
    to: id(raw.to),
    protocol: options(raw.protocol, ['tcp']),
    port: port(raw.port),
    signal,
    observedAt: raw.observedAt,
    device: raw.device === undefined ? null : id(raw.device),
    session,
    note: raw.note === undefined ? null : description(raw.note)
  };
}

export function closureReport(raw) {
  object(raw, ['snapshot', 'from', 'until', 'observations']);
  const snapshot = checkHash(raw.snapshot);
  const from = date(raw.from);
  const until = date(raw.until);
  must(until >= from && until - from <= 48 * 3600 * 1000, 'bad_observation_window',
    '观察窗口最多 48 小时');
  const observations = array(raw.observations, 500, record, 1);
  indexed(observations);
  must(observations.every(item => {
    const stamp = date(item.observedAt);
    return stamp >= from && stamp <= until;
  }), 'observation_outside_window', '观察记录不在登记时段内');
  return {
    snapshot,
    from: raw.from,
    until: raw.until,
    fromMillis: from,
    untilMillis: until,
    observations
  };
}
