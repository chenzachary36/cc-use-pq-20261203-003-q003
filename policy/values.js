import { createHash } from 'node:crypto';

export class Problem extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function must(condition, code, message) {
  if (!condition) {
    throw new Problem(code, message);
  }
}

export function object(value, keys, extras = []) {
  must(value && typeof value === 'object' && !Array.isArray(value), 'expected_object', '输入应为对象');
  for (const key of keys) {
    must(Object.hasOwn(value, key), 'missing_field', `缺少字段 ${key}`);
  }
  for (const key of Object.keys(value)) {
    must(keys.includes(key) || extras.includes(key), 'unknown_field', `未知字段 ${key}`);
  }
  return value;
}

export function id(value) {
  must(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value), 'invalid_id', '需要简短小写编号');
  return value;
}

export function number(value, lower, upper) {
  must(Number.isSafeInteger(value) && value >= lower && value <= upper, 'invalid_number', '整数超出范围');
  return value;
}

export function options(value, choices) {
  must(choices.includes(value), 'invalid_option', '选项值无效');
  return value;
}

export function flag(value) {
  must(typeof value === 'boolean', 'invalid_flag', '需要布尔值');
  return value;
}

export function description(value) {
  must(typeof value === 'string' && value.trim().length > 0 && value.length <= 250
    && !/[\u0000-\u001f]/.test(value), 'invalid_description', '说明为空或超限');
  return value.trim();
}

export function array(value, maximum, parse, minimum = 0) {
  must(Array.isArray(value) && value.length >= minimum && value.length <= maximum,
    'invalid_array', '条目数量超出范围');
  return value.map(parse);
}

export function indexed(values, key = item => item.id) {
  const result = new Map();
  for (const entry of values) {
    const name = key(entry);
    must(!result.has(name), 'duplicate_entry', `条目重复 ${name}`);
    result.set(name, entry);
  }
  return result;
}

export function canonical(value) {
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join(',') + ']';
  }
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export function digest(value) {
  return createHash('sha256').update(canonical(value)).digest('hex');
}

export function checkHash(value) {
  must(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value), 'invalid_hash', '需要 SHA-256 指纹');
  return value;
}

export function date(value) {
  must(typeof value === 'string' && /^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value),
    'invalid_time', '时间应为 UTC，含三位毫秒');
  const millis = Date.parse(value);
  must(Number.isFinite(millis) && new Date(millis).toISOString() === value,
    'invalid_time', '时间无效');
  return millis;
}

export function ordered(values) {
  return [...values].sort((a, b) => a.id.localeCompare(b.id));
}
