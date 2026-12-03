import { normalizeTopology } from '../policy/topology.js';
import { digest, must } from '../policy/values.js';
import { lostCoverage } from '../verification/invariants.js';
import { compare, review } from '../verification/review.js';

function patch(before, observed) {
  const targets = new Map(before.map(item => [item.id, item]));
  const notes = [];
  for (const actual of observed) {
    const intended = targets.get(actual.id);
    if (!intended) {
      notes.push({ id: actual.id, kind: 'unexpected', restore: false });
    } else {
      const fields = Object.keys(intended).filter(key => digest(actual[key]) !== digest(intended[key]));
      if (fields.length) {
        notes.push({ id: actual.id, kind: 'changed', fields, restore: true });
      }
      targets.delete(actual.id);
    }
  }
  for (const row of targets.values()) {
    notes.push({ id: row.id, kind: 'missing', restore: false });
  }
  return notes;
}

export function restorationReport(previous, observed, obligations) {
  const known = normalizeTopology(previous);
  const current = normalizeTopology(observed);
  const safe = review(known, obligations);
  const actual = review(current, obligations);
  const lost = lostCoverage(safe, actual);
  const sourceFingerprint = digest(known);
  const observedFingerprint = digest(current);
  const differences = {
    zones: patch(known.zones, current.zones),
    devices: patch(known.devices, current.devices),
    endpoints: patch(known.endpoints, current.endpoints)
  };
  const protectedChanges = compare(safe, actual);
  must(sourceFingerprint !== observedFingerprint || protectedChanges.length === 0,
    'recovery_integrity', '相同快照出现不一致的校验结果');
  return {
    sourceFingerprint,
    observedFingerprint,
    canClear: observedFingerprint === sourceFingerprint && actual.pass && lost.length === 0,
    observations: actual.findings.filter(item => !item.pass).concat(lost),
    differences,
    protectedChanges
  };
}
