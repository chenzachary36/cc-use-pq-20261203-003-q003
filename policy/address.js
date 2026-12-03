import { must, number } from './values.js';

export function ip(raw) {
  must(typeof raw === 'string' && /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(raw),
    'invalid_ip', '需要规范的 IPv4 地址');
  let result = 0;
  for (const octet of raw.split('.')) {
    result = result * 256 + number(Number(octet), 0, 255);
  }
  return result;
}

export function prefix(raw) {
  must(typeof raw === 'string' && /^[\d.]+\/(?:[0-9]|[12][0-9]|3[0-2])$/.test(raw),
    'invalid_prefix', '需要规范的 IPv4 CIDR');
  const [address, bits] = raw.split('/');
  const first = ip(address);
  const width = Number(bits);
  const length = 2 ** (32 - width);
  must(first % length === 0, 'noncanonical_prefix', 'CIDR 应从网络地址开始');
  return { raw, first, last: first + length - 1, width };
}

export function contains(block, address) {
  return block.first <= address && block.last >= address;
}

export function overlapping(a, b) {
  return a.first <= b.last && b.first <= a.last;
}

export function prefixCovers(a, b) {
  return a.first <= b.first && a.last >= b.last;
}
