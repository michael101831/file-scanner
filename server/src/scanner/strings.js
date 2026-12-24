const MIN_LENGTH = 6;

export function extractStrings(buffer, { minLength = MIN_LENGTH, limit = 4000 } = {}) {
  const ascii = [];
  const utf16 = [];
  let current = "";

  for (let i = 0; i < buffer.length && ascii.length < limit; i += 1) {
    const byte = buffer[i];
    if (byte >= 32 && byte <= 126) {
      current += String.fromCharCode(byte);
    } else {
      if (current.length >= minLength) ascii.push(current);
      current = "";
    }
  }
  if (current.length >= minLength) ascii.push(current);

  current = "";
  for (let i = 0; i + 1 < buffer.length && utf16.length < limit; i += 2) {
    const code = buffer[i] | (buffer[i + 1] << 8);
    if (code >= 32 && code <= 126 && buffer[i + 1] === 0) {
      current += String.fromCharCode(code);
    } else {
      if (current.length >= minLength) utf16.push(current);
      current = "";
    }
  }
  if (current.length >= minLength) utf16.push(current);

  return { ascii, utf16, all: [...ascii, ...utf16] };
}

export function joinedStrings(buffer) {
  return extractStrings(buffer).all.join("\n");
}
