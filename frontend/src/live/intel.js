export function formatIntel(result) {
  if (!result) return 'Lookup not run.';
  if (result.source === 'private/reserved') return 'Private/reserved address';
  const providerStates = Object.values(result.provenance?.providers || {});
  if (result.source === 'unavailable' && providerStates.length
      && providerStates.every(item => item?.status === 'not_configured')) return 'Not configured';
  if (result.source === 'unavailable') return 'Lookup unavailable';
  return `${result.source} · ${result.malicious === null ? 'No verdict' : result.malicious ? 'Flagged' : 'Not flagged'}`
    + `${result.score == null ? '' : ` · Score ${result.score}`}`;
}
