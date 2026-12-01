const CHARACTER_SETS = [
  { pattern: /[a-z]/, size: 26 },
  { pattern: /[A-Z]/, size: 26 },
  { pattern: /[0-9]/, size: 10 },
  { pattern: /[^A-Za-z0-9]/, size: 33 }
];

export function getCharacterPoolSize(password) {
  if (!password) return 0;
  return CHARACTER_SETS.reduce((total, set) => (
    total + (set.pattern.test(password) ? set.size : 0)
  ), 0);
}

// This models a random selection from the observed character set; human choices are less random.
export function estimateEntropy(password) {
  const poolSize = getCharacterPoolSize(password);
  if (!password || poolSize === 0) return 0;
  return Array.from(password).length * Math.log2(poolSize);
}

export function describeEntropy(bits) {
  if (bits < 28) return 'A small search space under this simplified model; avoid using it for important accounts.';
  if (bits < 60) return 'Some variety, but a long passphrase or a randomly generated password is a safer choice.';
  if (bits < 90) return 'A larger theoretical search space. Human choices and reuse can still reduce real-world safety.';
  return 'A very large theoretical search space if chosen randomly; this is not a guarantee of real-world security.';
}
