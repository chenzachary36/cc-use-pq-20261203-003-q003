import { checkHash, digest, must, number, object } from '../policy/values.js';

export const seed = '0'.repeat(64);

export function append(db, entry) {
  const last = db.first('SELECT sequence,hash FROM events ORDER BY sequence DESC LIMIT 1');
  const previous = last?.hash ?? seed;
  const sequence = (last?.sequence ?? 0) + 1;
  const hash = digest({ previous, sequence, entry });
  db.execute('INSERT INTO events VALUES(?,?,?,?)', sequence, previous, hash, JSON.stringify(entry));
  return { sequence, previous, hash, entry };
}

export function ledger(db, cursor = {}) {
  object(cursor, [], ['after', 'limit', 'anchor']);
  const after = cursor.after === undefined ? 0 : number(cursor.after, 0, Number.MAX_SAFE_INTEGER - 101);
  const limit = cursor.limit === undefined ? 25 : number(cursor.limit, 1, 100);
  const anchor = cursor.anchor === undefined ? null : checkHash(cursor.anchor);
  const previous = after === 0 ? seed : db.first('SELECT hash FROM events WHERE sequence=?', after)?.hash;
  must(previous, 'event_cursor_missing', '回查位置不存在');
  must(!anchor || anchor === previous, 'event_anchor_mismatch', '记录与提供的外部锚点不符');
  const rows = db.all('SELECT sequence,previous,hash,body FROM events WHERE sequence>? ORDER BY sequence LIMIT ?',
    after, limit + 1);
  const page = rows.slice(0, limit);
  let last = previous;
  let seq = after;
  const issues = [];
  const entries = page.map(row => {
    const entry = JSON.parse(row.body);
    seq += 1;
    if (row.sequence !== seq || row.previous !== last
      || row.hash !== digest({ previous: row.previous, sequence: row.sequence, entry })) {
      issues.push({ sequence: row.sequence, code: 'event_integrity' });
    }
    last = row.hash;
    seq = row.sequence;
    return { sequence: row.sequence, previous: row.previous, hash: row.hash, entry };
  });
  return { entries, issues, checkpoint: { after: seq, anchor: last },
    next: rows.length > limit ? { after: seq, anchor: last } : null };
}
