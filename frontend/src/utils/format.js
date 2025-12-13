export function formatPct(value, decimals = 2) {
  if (value === null || value === undefined) return 'N/A'
  return `${(Number(value) * 100).toFixed(decimals)}%`
}

export function formatNum(value, decimals = 2) {
  if (value === null || value === undefined) return 'N/A'
  return Number(value).toFixed(decimals)
}
