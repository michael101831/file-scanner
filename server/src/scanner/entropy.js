export function shannonEntropy(buffer) {
  if (!buffer.length) return 0;

  const counts = new Uint32Array(256);
  for (let i = 0; i < buffer.length; i += 1) {
    counts[buffer[i]] += 1;
  }

  let entropy = 0;
  const length = buffer.length;
  for (let i = 0; i < 256; i += 1) {
    if (!counts[i]) continue;
    const p = counts[i] / length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function windowEntropies(buffer, windowSize = 256) {
  if (buffer.length < windowSize) {
    return [shannonEntropy(buffer)];
  }

  const values = [];
  const step = Math.max(windowSize, Math.floor(buffer.length / 64));
  for (let offset = 0; offset + windowSize <= buffer.length; offset += step) {
    values.push(shannonEntropy(buffer.subarray(offset, offset + windowSize)));
  }
  return values;
}
