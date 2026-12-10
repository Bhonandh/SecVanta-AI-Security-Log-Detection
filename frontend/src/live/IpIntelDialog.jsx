import { useState } from 'react';
import { formatIntel } from './intel.js';
import useDialogAccessibility from './useDialogAccessibility.js';

export default function IpIntelDialog({ ip, apiFetch, onClose }) {
  const dialogRef = useDialogAccessibility(onClose);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function lookup() {
    setBusy(true);
    setError('');
    try {
      const response = await apiFetch(`/intel/${encodeURIComponent(ip)}`);
      setResult(await response.json());
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  }

  return <div className="drawer-backdrop live-intel-backdrop" onClick={onClose}>
    <section className="live-intel-dialog" role="dialog" aria-modal="true" aria-labelledby="intel-dialog-title"
      ref={dialogRef} onClick={event => event.stopPropagation()}>
      <header>
        <div><p className="live-eyebrow">THREAT INTELLIGENCE</p><h2 id="intel-dialog-title">IP reputation</h2></div>
        <button type="button" className="live-icon-button" data-dialog-initial-focus onClick={onClose}
          aria-label="Close IP intelligence">×</button>
      </header>
      <code className="live-intel-ip">{ip}</code>
      <p className="live-intel-state" role="status">{formatIntel(result)}</p>
      {result?.country && <p>Country: {result.country}</p>}
      {result?.isp && <p>Network: {result.isp}</p>}
      {result?.reports != null && <p>Reports: {result.reports}</p>}
      {error && <p className="live-intel-error" role="alert">{error}</p>}
      <p className="live-intel-privacy">No lookup occurs until you select the button. Private and reserved addresses are not sent to providers.</p>
      <footer>
        <button type="button" className="live-button secondary" onClick={onClose}>Close</button>
        <button type="button" className="live-button" onClick={lookup} disabled={busy}>
          {busy ? 'Looking up…' : result ? 'Check again' : 'Look up threat intelligence'}
        </button>
      </footer>
    </section>
  </div>;
}
