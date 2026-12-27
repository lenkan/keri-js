// CodeMirror measures text with this when someone types, and jsdom does not have it
Object.assign(Range.prototype, { getClientRects: () => [] });
