const CHARACTER_GROUPS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?'
};

function randomIndex(max) {
  const limit = Math.floor(256 / max) * max;
  const byte = new Uint8Array(1);
  do {
    crypto.getRandomValues(byte);
  } while (byte[0] >= limit);
  return byte[0] % max;
}

export function generatePassword(length, options) {
  if (!Number.isInteger(length) || length < 12 || length > 64) {
    throw new RangeError('Password length must be between 12 and 64 characters.');
  }
  const groups = Object.entries(CHARACTER_GROUPS)
    .filter(([name]) => options[name])
    .map(([, characters]) => characters);
  if (groups.length === 0) throw new Error('Select at least one character type.');
  if (groups.length > length) throw new RangeError('Password length is too short for the selected character types.');

  const alphabet = groups.join('');
  const result = groups.map(group => group[randomIndex(group.length)]);
  while (result.length < length) result.push(alphabet[randomIndex(alphabet.length)]);

  // Shuffle so the required character from each selected group is not at a predictable position.
  for (let index = result.length - 1; index > 0; index -= 1) {
    const swapIndex = randomIndex(index + 1);
    [result[index], result[swapIndex]] = [result[swapIndex], result[index]];
  }
  return result.join('');
}
