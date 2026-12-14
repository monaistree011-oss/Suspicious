import assert from 'node:assert/strict';
import test from 'node:test';
import { deriveEngineContributions, getThreatSummary } from '../src/components/ThreatAnalyticsChart';

function localScan(rules: number, yara: number, reputation: number) {
  const sources = {
    rules: { points: rules, contribution: 0 },
    yara: { points: yara, contribution: 0 },
    reputation: { points: reputation, contribution: 0 },
  };
  const data = { model_contributions: { sources } };
  const { score } = getThreatSummary(data);
  return { score, ...deriveEngineContributions(data, score) };
}

test('a zero score keeps all three checks visible without a top driver', () => {
  const scan = localScan(0, 0, 0);
  assert.equal(scan.score, 0);
  assert.deepEqual(scan.items.map(item => item.contribution), [0, 0, 0]);
  assert.equal(scan.topContributor, undefined);
});

test('point totals and relative shares are separate, including rounding', () => {
  const scan = localScan(18, 74, 0);
  assert.equal(scan.score, 92);
  assert.deepEqual(scan.items.map(item => item.contribution), [20, 80, 0]);
  assert.equal(scan.topContributor?.name, 'YARA');
  assert.equal(localScan(18, 0, 0).topContributor?.contribution, 100);
  assert.deepEqual(localScan(1, 1, 1).items.map(item => item.contribution), [34, 33, 33]);
});

test('the explicit verdict wins over a binary label and score thresholds', () => {
  assert.deepEqual(getThreatSummary({ phishing_score: 0.77, verdict: 'SUSPICIOUS', label: 1 }),
    { score: 77, tier: 'moderate' });
  assert.equal(getThreatSummary({ verdict: 'INCONCLUSIVE', label: 0 }).tier, 'inconclusive');
});

test('supports combined class probabilities, malware alone and the ten-point scale', () => {
  assert.equal(getThreatSummary({ probs: { phishing: 0.38, malware: 0.42 } }).score, 80);
  assert.equal(getThreatSummary({ probs: { malware: 0.42 } }).score, 42);
  assert.equal(getThreatSummary({ score: 6.4 }).score, 64);
  assert.equal(getThreatSummary({ phishing_score: 0, score: 6.4 }).score, 0);
  assert.equal(getThreatSummary({ phishing_score: NaN }).score, null);
});

test('explicit model weights retain inactive rows without giving them credit', () => {
  const metric = { contribution: 100, risk_score: null, detail: '' };
  const result = deriveEngineContributions({ model_contributions: {
    bert: { ...metric, active: true }, resnet: { ...metric, active: false },
  } }, 45);
  assert.deepEqual(result.items.map(item => item.contribution), [100, 0]);
  assert.equal(result.topContributor?.name, 'BERT');
});
