import test from 'node:test';
import assert from 'node:assert/strict';
import { runAllCryptoTests } from '../src/crypto/testRunner.ts';

const suite = runAllCryptoTests();

for (const tc of suite.results) {
  test(`[${tc.category}] ${tc.id}: ${tc.name}`, () => {
    assert.equal(tc.passed, true, tc.detail);
  });
}
