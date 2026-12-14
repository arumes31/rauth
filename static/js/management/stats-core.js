export const actionColors = {
  authenticated: "#22c55e",
  bypass: "#38bdf8",
  blocked: "#ef4444",
  login_required: "#eab308",
  rate_limited: "#fb923c",
  error: "#c084fc",
};
export const actionLabels = {
  authenticated: "Authenticated",
  bypass: "Public access",
  blocked: "Blocked",
  login_required: "Login required",
  rate_limited: "Rate limited",
  error: "Error",
};
export function finite(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? value
    : null;
}
export function formatNumber(value) {
  return finite(value) === null
    ? "—"
    : new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(
        value,
      );
}
export function milliseconds(value) {
  return finite(value) === null ? "—" : `${formatNumber(value)} ms`;
}
export function bytes(value) {
  if (finite(value) === null) return "—";
  const units = ["B", "KiB", "MiB", "GiB"];
  let index = 0;
  while (value >= 1024 && index < 3) {
    value /= 1024;
    index++;
  }
  return `${formatNumber(value)} ${units[index]}`;
}
export function summary(data) {
  const counts = {};
  for (const row of data.actions || [])
    counts[row.key] = finite(row.count) || 0;
  return {
    Total: data.total,
    Allowed: (counts.authenticated || 0) + (counts.bypass || 0),
    Blocked: counts.blocked || 0,
    Login: counts.login_required || 0,
    Errors: (counts.error || 0) + (counts.rate_limited || 0),
  };
}
export function metricValues(snapshot) {
  const values = {};
  for (const point of snapshot?.points || []) {
    if (finite(point.value) !== null) values[point.name] = point.value;
  }
  return values;
}
export function nodeLabel(node) {
  return node.node_name || node.node_id || "Unknown node";
}
export function chartPosition(at, start, end, width) {
  const value = Date.parse(at),
    lo = Date.parse(start),
    hi = Date.parse(end);
  return Number.isFinite(value) && hi > lo
    ? Math.max(0, Math.min(width, ((value - lo) / (hi - lo)) * width))
    : null;
}
// stackBuckets groups timeline points by bucket time: [{time, counts, total}].
export function stackBuckets(points) {
  const byTime = new Map();
  for (const p of points || []) {
    const count = finite(p.count) || 0;
    let b = byTime.get(p.time);
    if (!b) byTime.set(p.time, (b = { time: p.time, counts: {}, total: 0 }));
    b.counts[p.action] = (b.counts[p.action] || 0) + count;
    b.total += count;
  }
  return [...byTime.values()];
}
// unusualBuckets marks buckets above 3x the median bucket total of the
// visible window (and at least minCount). There is no weekly baseline, and
// empty buckets are not sent, so the median is over buckets with traffic.
export function unusualBuckets(buckets, minCount = 20) {
  const totals = buckets.map((b) => b.total).sort((a, b) => a - b);
  if (totals.length < 4) return new Set();
  const mid = totals.length >> 1;
  const median = totals.length % 2 ? totals[mid] : (totals[mid - 1] + totals[mid]) / 2;
  return new Set(buckets.filter((b) => b.total >= minCount && b.total > 3 * median).map((b) => b.time));
}
function span(ms) {
  const s = Math.round(ms / 1000);
  if (s < 120) return `${s} seconds`;
  if (s < 7200) return `${Math.round(s / 60)} minutes`;
  if (s < 172800) return `${Math.round(s / 3600)} hours`;
  return `${Math.round(s / 86400)} days`;
}
// headline compares the second half of the loaded window with the first half
// (the previous equal window) and names the action that changed most.
export function headline(data, minCount = 10) {
  const start = Date.parse(data.start),
    end = Date.parse(data.end);
  if (!(end > start)) return "";
  const mid = (start + end) / 2,
    halves = {};
  for (const p of data.timeline || []) {
    const at = Date.parse(p.time);
    if (!Number.isFinite(at)) continue;
    (halves[p.action] ||= [0, 0])[at >= mid ? 1 : 0] += finite(p.count) || 0;
  }
  let best = null;
  for (const [action, [before, after]] of Object.entries(halves)) {
    if (Math.max(before, after) < minCount) continue;
    if (!best || Math.abs(after - before) > Math.abs(best.after - best.before))
      best = { action, before, after };
  }
  if (!best || best.after === best.before)
    return "No notable change between the two halves of this window.";
  const half = span((end - start) / 2),
    label = actionLabels[best.action] || best.action,
    change = best.before
      ? `${formatNumber(Math.round((Math.abs(best.after - best.before) / best.before) * 100))}%`
      : "from zero";
  return `${label} ${best.after > best.before ? "rose" : "fell"} ${change} in the last ${half} (${formatNumber(best.after)} vs ${formatNumber(best.before)} in the ${half} before).`;
}
