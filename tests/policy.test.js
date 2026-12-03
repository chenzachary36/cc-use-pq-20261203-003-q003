import assert from 'node:assert/strict';
import test from 'node:test';
import { contains, ip, overlapping, prefix, prefixCovers } from '../policy/address.js';
import { contracts } from '../policy/contracts.js';
import { filter, rules, shadowed } from '../policy/filters.js';
import { normalizeTopology, topology } from '../policy/topology.js';
import { digest } from '../policy/values.js';
import { promises, topologyModel, traffic } from '../examples/scenario.js';

test('CIDR 无符号边界和网络选择不受 JS 位运算影响', () => {
  const all = prefix('0.0.0.0/0');
  const upper = prefix('255.255.255.128/25');
  assert.equal(ip('255.255.255.255'), 4_294_967_295);
  assert.equal(upper.first, 4_294_967_168);
  assert.equal(upper.last, 4_294_967_295);
  assert.equal(contains(upper, ip('255.255.255.127')), false);
  assert.equal(contains(upper, ip('255.255.255.128')), true);
  assert.equal(prefixCovers(all, upper), true);
  assert.equal(overlapping(upper, prefix('255.255.255.0/25')), false);
  assert.equal(overlapping(upper, prefix('255.255.255.0/24')), true);
  assert.throws(() => prefix('10.40.1.3/24'), error => error.code === 'noncanonical_prefix');
  assert.throws(() => ip('010.40.1.3'), error => error.code === 'invalid_ip');
  assert.throws(() => ip('256.1.2.3'), error => error.code === 'invalid_number');
});

test('拓扑指纹保留规则顺序，输入中的集合顺序不会误报漂移', () => {
  const net = topologyModel();
  const reordered = structuredClone(net);
  reordered.devices.reverse();
  reordered.zones.reverse();
  reordered.endpoints.reverse();
  for (const device of reordered.devices) {
    device.peers.reverse();
    device.routes.reverse();
  }
  assert.notEqual(digest(net), digest(reordered));
  assert.equal(digest(net), digest(normalizeTopology(reordered)));
  reordered.devices.find(device => device.id === 'radio').rules.reverse();
  assert.notEqual(digest(net), digest(normalizeTopology(reordered)));
});

test('拓扑拒绝重复地址、非直邻下一跳和单边连接', () => {
  const net = topologyModel();
  const duplicate = structuredClone(net);
  duplicate.endpoints.find(item => item.id === 'car-two').address = duplicate.endpoints.find(item => item.id === 'car-one').address;
  assert.throws(() => topology(duplicate), error => error.code === 'duplicate_entry');
  const wrongRoute = structuredClone(net);
  wrongRoute.devices.find(device => device.id === 'radio').routes[0].via = 'clinical-edge';
  assert.throws(() => topology(wrongRoute), error => error.code === 'unreachable_next_hop');
  const oneSide = structuredClone(net);
  oneSide.devices.find(device => device.id === 'relay').peers = ['core'];
  assert.throws(() => topology(oneSide), error => error.code === 'invalid_peer');
  const misplaced = structuredClone(net);
  misplaced.endpoints.find(item => item.id === 'handover').address = '10.40.3.200';
  assert.throws(() => topology(misplaced), error => error.code === 'outside_zone');
});

test('首条规则决定，而已跟踪的返回匹配限定于当前节点', () => {
  const net = topology(topologyModel());
  const list = rules([
    { id: 'temporarily-close', action: 'deny', source: {}, destination: { zone: 'operator' } },
    traffic('normal-car', 'vehicle', 'operator')
  ], net.zones);
  const request = { source: net.endpoints.get('car-one'), destination: net.endpoints.get('dispatch'),
    protocol: 'tcp', port: 443 };
  assert.equal(filter(list, request).rule, 'temporarily-close');
  assert.equal(filter(list, request).action, 'deny');
  assert.deepEqual(shadowed(list), [{ rule: 'normal-car', covering: 'temporarily-close', differentAction: true }]);
  const reverse = { ...request, source: request.destination, destination: request.source, port: 49152 };
  assert.deepEqual(filter(list, reverse), { action: 'deny', mechanism: 'default', rule: null, track: false });
  assert.equal(filter(list, reverse, true).mechanism, 'session-return');
  const illegal = [{ ...traffic('udp-track', 'vehicle', 'operator'), protocol: 'udp' }];
  assert.throws(() => rules(illegal, net.zones), error => error.code === 'invalid_tracking');
});

test('合法预检必须显式声明隔离承诺与通信承诺', () => {
  assert.throws(() => contracts(promises.slice(0, 2)), error => error.code === 'missing_category');
  const double = structuredClone(promises);
  double[0].source = { zone: 'vehicle', endpoint: 'car-one' };
  assert.throws(() => contracts(double), error => error.code === 'bad_selector');
  const incorrect = structuredClone(promises);
  incorrect[0].returnPort = 30;
  assert.throws(() => contracts(incorrect), error => error.code === 'invalid_number');
  const normal = contracts(promises);
  assert.deepEqual(normal.map(item => item.id), ['dispatch-to-clinic', 'public-separated', 'vehicle-to-dispatch']);
  assert.ok(normal.every(item => item.returnPort === 49152));
});
