import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePassword } from '../js/analyzer.js';
import { estimateEntropy, getCharacterPoolSize } from '../js/entropy.js';
import { generatePassword } from '../js/generator.js';

test('empty input produces an empty analysis without a positive score', () => {
  const result = analyzePassword('');
  assert.equal(result.empty, true);
  assert.equal(result.score, 0);
  assert.equal(result.entropy, 0);
});

test('composition, common words, sequences, and keyboard patterns are detected', () => {
  const result = analyzePassword('Qwerty123!');
  assert.equal(result.counts.uppercase, 1);
  assert.equal(result.counts.lowercase, 5);
  assert.equal(result.counts.numbers, 3);
  assert.equal(result.counts.symbols, 1);
  assert.equal(result.keyboard, true);
  assert.equal(result.sequential, true);
  assert.equal(result.dictionaryWord, true);
});

test('repeated chunks and substitution variants are reported', () => {
  assert.equal(analyzePassword('abcabcabc!').repeatedPattern, true);
  assert.equal(analyzePassword('P@ssword123!').substitution, true);
  assert.equal(analyzePassword('Qwerty123!').substitution, false);
});

test('entropy increases with length and character-set diversity', () => {
  assert.equal(getCharacterPoolSize('abc'), 26);
  assert.equal(getCharacterPoolSize('aA1!'), 95);
  assert.ok(estimateEntropy('aA1!aA1!') > estimateEntropy('aaaaaaaa'));
});

test('generator includes each selected type and validates its configuration', () => {
  const password = generatePassword(24, { uppercase: true, lowercase: true, numbers: true, symbols: true });
  assert.equal(password.length, 24);
  assert.match(password, /[A-Z]/);
  assert.match(password, /[a-z]/);
  assert.match(password, /[0-9]/);
  assert.match(password, /[^A-Za-z0-9]/);
  assert.throws(() => generatePassword(11, { lowercase: true }), RangeError);
  assert.throws(() => generatePassword(16, {}), /Select at least one/);
});
