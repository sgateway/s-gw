type Bounds = { left: number; right: number; top: number; bottom: number };

export function clippedByBounds(rect: Bounds, bounds: Bounds, overflowX: string, overflowY: string, edge = 0): boolean {
  const clips = (value: string) => ["hidden", "clip", "auto", "scroll"].includes(value);
  if (clips(overflowX) && (rect.left - edge < bounds.left || rect.right + edge > bounds.right)) return true;
  return clips(overflowY) && (rect.top - edge < bounds.top || rect.bottom + edge > bounds.bottom);
}
