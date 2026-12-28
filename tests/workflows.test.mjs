// Runs the code of single n8n nodes, the way n8n calls it.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

function run(file, node, { json, input, nodes = {} }) {
  const flow = JSON.parse(readFileSync(new URL(`../n8n/workflows/${file}.json`, import.meta.url), 'utf8'));
  const { jsCode } = flow.nodes.find(n => n.name === node).parameters;
  const items = list => ({ all: () => list.map(j => ({ json: j })), first: () => ({ json: list[0] }) });
  return new Function('$json', '$input', '$', '$execution', jsCode)(
    json, items(input || [json]), name => items(nodes[name]), { id: 'test' }).map(i => i.json);
}

const propose = incident => run('aegis-containment', 'Propose containment actions', { json: { incident: { id: 1 }, ...incident } })
  .map(a => `${a.playbook} ${a.target}`);

test('a host is isolated whichever alert came first', () => {
  const alerts = ['ids', 'endpoint'].map(source => ({ source, asset_identifier: 'ws-1', asset_kind: 'workstation' }));
  const techniques = [{ tactic: 'execution' }];
  assert.deepEqual(propose({ alerts, techniques }), ['isolate_host ws-1']);
  assert.deepEqual(propose({ alerts: alerts.reverse(), techniques }), ['isolate_host ws-1']);
  assert.deepEqual(propose({ alerts: alerts.filter(a => a.source === 'ids'), techniques }), []);
});

test('a denied action is not proposed again', () => {
  const indicators = [{ type: 'ip', value: '203.0.113.66', reputation: 90 }];
  const after = status => propose({ indicators, playbook_runs: [{ playbook: 'block_ip', target: '203.0.113.66', status }] });
  assert.deepEqual(['awaiting_approval', 'approved', 'executed', 'denied'].map(after), [[], [], [], []]);
  assert.deepEqual(after('expired'), ['block_ip 203.0.113.66']);
});

test('one VirusTotal engine out of 70 is a low score', () => {
  const score = stats => run('aegis-enrich-indicator', 'Parse verdicts (per provider)', {
    input: [{ data: { attributes: { last_analysis_stats: stats } } }],
    nodes: { 'Build intel provider plan': [{ provider: 'virustotal', value: 'x', type: 'hash' }] },
  })[0].verdicts[0];
  assert.deepEqual([1, 5, 12].map(malicious => score({ malicious, undetected: 60 }).score), [10, 50, 100]);
  assert.equal(score({ malicious: 1, undetected: 69 }).malicious, false);
});
