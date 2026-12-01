import { estimateEntropy } from './entropy.js';

const COMMON_PASSWORDS = new Set([
  '123456', '123456789', '12345678', 'password', 'password1', '1234567890',
  'qwerty', 'qwerty123', 'admin', 'admin123', 'letmein', 'welcome',
  'iloveyou', 'monkey', 'dragon', 'football', 'abc123', 'login',
  'passw0rd', 'P@ssw0rd'.toLowerCase(), 'trustno1', 'sunshine'
]);
const DICTIONARY_WORDS = [
  'password', 'welcome', 'admin', 'secret', 'love', 'dragon', 'monkey',
  'football', 'baseball', 'master', 'freedom', 'iloveyou', 'sunshine',
  'princess', 'computer', 'security', 'letmein', 'qwerty'
];
const KEYBOARD_PATTERNS = [
  'qwerty', 'asdf', 'zxcv', 'qazwsx', '1qaz', '2wsx', '12345',
  '09876', '!@#$%', 'qwertyuiop'
];
const LEET_MAP = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's' };
const SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '0123456789'];

function normalizeSubstitutions(value) {
  return value.toLowerCase().replace(/[013457@$]/g, character => LEET_MAP[character]);
}

function hasSequence(password) {
  const value = password.toLowerCase();
  return SEQUENCES.some(sequence => {
    for (let index = 0; index <= sequence.length - 3; index += 1) {
      const run = sequence.slice(index, index + 3);
      if (value.includes(run) || value.includes(Array.from(run).reverse().join(''))) return true;
    }
    return false;
  });
}

function hasRepeatedPattern(password) {
  return /(.{1,4})\1+/i.test(password);
}

export function analyzePassword(password) {
  const characters = Array.from(password);
  const length = characters.length;
  const counts = {
    uppercase: (password.match(/[A-Z]/g) || []).length,
    lowercase: (password.match(/[a-z]/g) || []).length,
    numbers: (password.match(/[0-9]/g) || []).length,
    symbols: (password.match(/[^A-Za-z0-9]/g) || []).length
  };
  const repeats = length - new Set(characters).size;
  const repeatedPattern = length > 0 && hasRepeatedPattern(password);
  const sequential = length > 0 && hasSequence(password);
  const keyboard = length > 0 && KEYBOARD_PATTERNS.some(pattern => password.toLowerCase().includes(pattern));
  const lettersOnly = password.toLowerCase().replace(/[^a-z]/g, '');
  const normalized = normalizeSubstitutions(password).replace(/[^a-z]/g, '');
  const commonPassword = COMMON_PASSWORDS.has(password.toLowerCase());
  const dictionaryWord = length > 0 && DICTIONARY_WORDS.some(word => lettersOnly.includes(word));
  const substitution = !dictionaryWord && /[013457@$]/.test(password)
    && DICTIONARY_WORDS.some(word => normalized.includes(word));
  const entropy = estimateEntropy(password);
  const classes = Object.values(counts).filter(count => count > 0).length;
  const lengthPoints = Math.min(30, length / 20 * 30);
  const diversityPoints = classes / 4 * 25;
  const entropyPoints = Math.min(35, entropy / 100 * 35);
  const uniquenessPoints = length ? (new Set(characters).size / length) * 10 : 0;
  let score = lengthPoints + diversityPoints + entropyPoints + uniquenessPoints;
  if (length < 8) score -= 20;
  else if (length < 12) score -= 10;
  if (commonPassword) score -= 45;
  if (dictionaryWord) score -= 22;
  if (repeatedPattern) score -= 18;
  if (repeats >= Math.max(2, Math.floor(length / 3))) score -= 8;
  if (sequential) score -= 18;
  if (keyboard) score -= 20;
  score = length ? Math.max(0, Math.min(100, Math.round(score))) : 0;

  let strength = 'Very weak';
  if (score >= 80) strength = 'Very strong';
  else if (score >= 60) strength = 'Strong';
  else if (score >= 40) strength = 'Fair';
  else if (score >= 20) strength = 'Weak';

  return {
    empty: length === 0,
    length,
    counts,
    repeats,
    repeatedPattern,
    sequential,
    keyboard,
    commonPassword,
    dictionaryWord,
    substitution,
    entropy,
    score,
    strength
  };
}
