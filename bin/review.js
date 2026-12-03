import { mkdir, readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { contracts } from '../policy/contracts.js';
import { inventory, matchInventory } from '../verification/coverage.js';
import { normalizeTopology } from '../policy/topology.js';
import { digest, must, number } from '../policy/values.js';
import { review } from '../verification/review.js';

const help = {
  usage: 'node bin/review.js 命令 参数',
  commands: [
    'check 拓扑 承诺',
    'coverage 拓扑 承诺 服务清单',
    'initialize 记录库 登记文件',
    'register 记录库 设计者 变更方案',
    'approve 记录库 安全审核员 方案编号 末阶段指纹',
    'observe 记录库 观察员 方案编号 现场观察',
    'reconcile 记录库 安全审核员 方案编号 恢复观察',
    'close 记录库 安全审核员 收口登记',
    'connections 记录库 收口编号 连接报告',
    'clear-closure 记录库 安全审核员 收口编号 核对指纹',
    'closure 记录库 收口编号',
    'restore-report 记录库 方案编号',
    'status 记录库 [方案编号]',
    'inspect 记录库 [快照指纹]',
    'evidence 记录库 观察清单',
    'verify 记录库',
    'history 记录库 [起始位置] [页大小] [外部锚点]'
  ]
};

async function input(file) {
  must(file, 'arguments', '需要本地 JSON 文件');
  const info = await stat(file);
  must(info.isFile() && info.size <= 1_048_576, 'input_size', '输入需要是 1 MiB 以内的文件');
  const data = await readFile(file);
  must(data.byteLength <= 1_048_576, 'input_size', '输入超过 1 MiB');
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
}

function amount(value) {
  must(/^\d+$/.test(value), 'arguments', '分页参数应为十进制整数');
  return number(Number(value), 0, Number.MAX_SAFE_INTEGER);
}

function arity(args, minimum, maximum = minimum) {
  must(args.length >= minimum && args.length <= maximum, 'arguments', '命令所需参数个数不匹配');
}

async function handle(api, action, args) {
  const [one, two, three] = args;
  switch (action) {
    case 'initialize':
      arity(args, 1);
      return api.initialize(await input(one));
    case 'register':
      arity(args, 2);
      return api.register(one, await input(two));
    case 'approve':
      arity(args, 3);
      return api.approve(one, two, three);
    case 'observe':
      arity(args, 3);
      return api.observe(one, two, await input(three));
    case 'reconcile':
      arity(args, 3);
      return api.reconcile(one, two, await input(three));
    case 'close':
      arity(args, 2);
      return api.closeAccess(one, await input(two));
    case 'connections':
      arity(args, 2);
      return api.observeConnections(one, await input(two));
    case 'clear-closure':
      arity(args, 3);
      return api.approveClosure(one, two, three);
    case 'closure':
      arity(args, 0, 1);
      return api.closureStatus(one);
    case 'restore-report':
      arity(args, 1);
      return api.previewRestoration(one);
    case 'status':
      arity(args, 0, 1);
      return api.status(one);
    case 'inspect':
      arity(args, 0, 1);
      return api.inspect(one);
    case 'evidence':
      arity(args, 1);
      return api.compareEvidence(await input(one));
    case 'verify':
      arity(args, 0);
      return api.verifyRecords();
    case 'history': {
      arity(args, 0, 3);
      const cursor = {};
      if (one !== undefined) cursor.after = amount(one);
      if (two !== undefined) cursor.limit = amount(two);
      if (three !== undefined) cursor.anchor = three;
      return api.history(cursor);
    }
    default:
      must(false, 'arguments', '未知命令');
  }
}

async function main() {
  const [action, first, ...rest] = process.argv.slice(2);
  if (!action || action === '--help') {
    return help;
  }
  if (action === 'check') {
    arity(rest, 1);
    const net = normalizeTopology(await input(first));
    return { fingerprint: digest(net), report: review(net, await input(rest[0])) };
  }
  if (action === 'coverage') {
    arity(rest, 2);
    return matchInventory(await input(first), contracts(await input(rest[0])), inventory(await input(rest[1])));
  }
  must(help.commands.some(command => command.startsWith(action + ' ')) && first,
    'arguments', '需要已登记的命令和记录库路径');
  const file = resolve(first);
  if (action === 'initialize') {
    await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  } else {
    const info = await stat(file);
    must(info.isFile(), 'input_database', '记录库不是文件');
  }
  const { openReview } = await import('../changes/session.js');
  const api = openReview(file);
  try {
    return await handle(api, action, rest);
  } finally {
    api.close();
  }
}

main().then(result => {
  console.log(JSON.stringify(result, null, 2));
  if (result.report?.pass === false || result.passed === false || result.issues?.length) process.exitCode = 2;
}).catch(error => {
  console.error(JSON.stringify({ error: error.code ?? 'input_error', message: error.message }));
  process.exitCode = 1;
});
