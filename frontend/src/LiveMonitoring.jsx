import { useEffect, useRef, useState } from 'react';
import LiveShell from './live/LiveShell.jsx';
import LiveFeed from './live/LiveFeed.jsx';
import Overview from './live/Overview.jsx';
import LiveIncidents from './live/Incidents.jsx';
import Sources from './live/Sources.jsx';
import TopEntities from './live/TopEntities.jsx';
import LiveSettings from './live/LiveSettings.jsx';
import AiPlaceholder from './live/AiPlaceholder.jsx';
import './live.css';

const MAX_FEED_ITEMS = 200;
const noop = () => {};

export default function LiveMonitoring({
  apiFetch,
  openIncident,
  externalError = '',
  onRetryExternalError = () => {},
  onModeChange = () => {},
  onSignOut = () => {},
  onAiStatus = noop,
  onMlStatus = noop,
  selectedIncidentId,
  onIncidentUpdate = noop,
}) {
  const [status, setStatus] = useState(null);
  const [items, setItems] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [liveIncidents, setLiveIncidents] = useState([]);
  const [incidentScope, setIncidentScope] = useState('live');
  const [newCount, setNewCount] = useState(0);
  const [newIds, setNewIds] = useState([]);
  const [series, setSeries] = useState(null);
  const [entities, setEntities] = useState(null);
  const [mlStatus, setMlStatus] = useState(null);
  const [aiStatus, setAiStatus] = useState(null);
  const [anomalies, setAnomalies] = useState([]);
  const [anomaliesAvailable, setAnomaliesAvailable] = useState(false);
  const [phaseError, setPhaseError] = useState('');
  const [entityMinutes, setEntityMinutes] = useState(5);
  const [observations, setObservations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionError, setActionError] = useState('');
  const [busy, setBusy] = useState(false);
  const [configBusy, setConfigBusy] = useState(false);
  const [paused, setPaused] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const cursor = useRef(0);
  const anomalyCursor = useRef(0);
  const pollDelay = useRef(2000);
  const pendingItems = useRef([]);
  const pendingUpdates = useRef([]);
  const highlightTimers = useRef(new Set());
  const pausedRef = useRef(paused);
  const actionRetry = useRef(null);
  pausedRef.current = paused;

  function highlightItems(ids) {
    if (!ids.length) return;
    setNewIds(previous => [...new Set([...ids, ...previous])].slice(0, MAX_FEED_ITEMS));
    const timer = window.setTimeout(() => {
      setNewIds(previous => previous.filter(id => !ids.includes(id)));
      highlightTimers.current.delete(timer);
    }, 900);
    highlightTimers.current.add(timer);
  }

  useEffect(() => {
    let active = true;
    let timer;
    async function poll() {
      let nextDelay = pollDelay.current;
      try {
        const [statusResponse, feedResponse, seriesResponse, entitiesResponse, incidentsResponse, liveIncidentsResponse, phaseResults, detailResponse] = await Promise.all([
          apiFetch('/live/status'), apiFetch(`/live/feed?since=${cursor.current}`),
          apiFetch('/live/series?minutes=60'),
          apiFetch(`/live/entities?minutes=${entityMinutes}`),
          apiFetch('/incidents?limit=200'),
          apiFetch('/live/incidents?limit=1000'),
          Promise.allSettled([
            apiFetch('/live/ml/status').then(response => response.json()),
            apiFetch('/live/ai/status').then(response => response.json()),
            apiFetch(`/live/anomalies?since=${anomalyCursor.current}`).then(response => response.json()),
          ]),
          selectedIncidentId ? apiFetch(`/incidents/${encodeURIComponent(selectedIncidentId)}`) : Promise.resolve(null),
        ]);
        const [nextStatus, feed, nextSeries, nextEntities, nextIncidents, nextLiveIncidents] = await Promise.all([
          statusResponse.json(), feedResponse.json(), seriesResponse.json(),
          entitiesResponse.json(), incidentsResponse.json(), liveIncidentsResponse.json(),
        ]);
        if (!active) return;
        pollDelay.current = 2000;
        nextDelay = 2000;
        setStatus(nextStatus);
        cursor.current = feed.next_id ?? cursor.current;
        if (Array.isArray(feed.updated_alerts) && feed.updated_alerts.length) {
          if (pausedRef.current) {
            pendingUpdates.current = feed.updated_alerts;
          } else {
            const updates = new Map(feed.updated_alerts.map(alert => [alert.id, alert]));
            setItems(previous => previous.map(item => updates.has(item.id)
              ? { ...item, alert: updates.get(item.id) } : item));
          }
        }
        if (Array.isArray(feed.items) && feed.items.length) {
          const incoming = [...feed.items].reverse();
          if (pausedRef.current) {
            pendingItems.current = [...incoming, ...pendingItems.current].slice(0, MAX_FEED_ITEMS);
            setNewCount(count => count + feed.items.length);
          } else {
            setItems(previous => [...incoming, ...previous].slice(0, MAX_FEED_ITEMS));
            highlightItems(incoming.map(item => item.id));
          }
        }
        setSeries(nextSeries);
        setEntities(nextEntities);
        setIncidents(Array.isArray(nextIncidents) ? nextIncidents : []);
        setLiveIncidents(Array.isArray(nextLiveIncidents) ? nextLiveIncidents : []);
        const [nextMl, nextAi, nextAnomalies] = phaseResults;
        if (nextMl.status === 'fulfilled') {
          setMlStatus(nextMl.value);
          onMlStatus(nextMl.value);
        } else {
          setMlStatus(null);
          onMlStatus(null);
        }
        if (nextAi.status === 'fulfilled') {
          setAiStatus(nextAi.value);
          onAiStatus(nextAi.value);
        } else {
          setAiStatus(null);
          onAiStatus(null);
        }
        if (nextAnomalies.status === 'fulfilled') {
          setAnomaliesAvailable(true);
          const next = nextAnomalies.value;
          anomalyCursor.current = next.next_id ?? anomalyCursor.current;
          if (Array.isArray(next.items) && next.items.length) {
            setAnomalies(previous => [...next.items.slice().reverse(), ...previous].slice(0, MAX_FEED_ITEMS));
          }
        } else {
          setAnomaliesAvailable(false);
        }
        const failure = phaseResults.find(result => result.status === 'rejected');
        setPhaseError(failure ? `Model data unavailable: ${failure.reason?.message || 'request failed'}` : '');
        if (detailResponse) {
          const detail = await detailResponse.json();
          if (active) onIncidentUpdate(detail);
        }
        setObservations(previous => [...previous, {
          at: Date.now(),
          lag: Number(nextStatus.lag_bytes) || 0,
          linesPerSecond: Number(nextStatus.lines_per_second) || 0,
        }].slice(-60));
        setError('');
      } catch (e) {
        if (active) {
          setError(e.message);
          pollDelay.current = Math.min(pollDelay.current * 2, 30000);
        }
      } finally {
        if (active) {
          setLoading(false);
          timer = window.setTimeout(poll, nextDelay);
        }
      }
    }
    poll();
    return () => { active = false; window.clearTimeout(timer); };
  }, [apiFetch, entityMinutes, refreshToken, selectedIncidentId, onAiStatus, onMlStatus, onIncidentUpdate]);

  useEffect(() => {
    if (paused) return;
    if (pendingUpdates.current.length) {
      const updates = new Map(pendingUpdates.current.map(alert => [alert.id, alert]));
      setItems(previous => previous.map(item => updates.has(item.id)
        ? { ...item, alert: updates.get(item.id) } : item));
      pendingItems.current = pendingItems.current.map(item => updates.has(item.id)
        ? { ...item, alert: updates.get(item.id) } : item);
      pendingUpdates.current = [];
    }
    if (!pendingItems.current.length) return;
    const pending = pendingItems.current;
    pendingItems.current = [];
    setItems(previous => [...pending, ...previous].slice(0, MAX_FEED_ITEMS));
    highlightItems(pending.map(item => item.id));
    setNewCount(0);
  }, [paused]);

  useEffect(() => () => {
    for (const timer of highlightTimers.current) window.clearTimeout(timer);
    highlightTimers.current.clear();
  }, []);

  async function toggle() {
    setBusy(true);
    setError('');
    setActionError('');
    try {
      const response = await apiFetch(status.running ? '/live/stop' : '/live/start', { method: 'POST' });
      setStatus(await response.json());
      actionRetry.current = null;
    } catch (e) {
      setActionError(e.message);
      actionRetry.current = toggle;
    } finally {
      setBusy(false);
    }
  }

  async function saveConfig(files) {
    setConfigBusy(true);
    setError('');
    setActionError('');
    try {
      const response = await apiFetch('/live/config', {
        method: 'PUT',
        body: JSON.stringify({ files }),
      });
      const result = await response.json();
      setStatus(previous => previous ? {
        ...previous,
        files: result.files.map(file => ({
          ...(previous.files || []).find(current => current.path === file.path),
          ...file,
        })),
      } : previous);
      setRefreshToken(value => value + 1);
      actionRetry.current = null;
      return result.files;
    } catch (e) {
      setActionError(e.message);
      actionRetry.current = () => saveConfig(files);
      return false;
    } finally {
      setConfigBusy(false);
    }
  }

  async function toggleAuto(ai_auto) {
    setConfigBusy(true);
    setActionError('');
    try {
      const response = await apiFetch('/live/config', { method: 'PUT', body: JSON.stringify({ ai_auto }) });
      const result = await response.json();
      setAiStatus(previous => previous ? { ...previous, ai_auto: result.ai_auto } : previous);
      onAiStatus(previous => previous ? { ...previous, ai_auto: result.ai_auto } : previous);
      setRefreshToken(value => value + 1);
      actionRetry.current = null;
    } catch (e) {
      setActionError(e.message);
      actionRetry.current = () => toggleAuto(ai_auto);
    } finally {
      setConfigBusy(false);
    }
  }

  async function seedBaseline(body) {
    setConfigBusy(true);
    setActionError('');
    try {
      await apiFetch('/live/ml/seed-baseline', { method: 'POST', body: JSON.stringify(body) });
      setRefreshToken(value => value + 1);
      actionRetry.current = null;
    } catch (e) {
      setActionError(e.message);
      actionRetry.current = () => seedBaseline(body);
    } finally {
      setConfigBusy(false);
    }
  }

  async function exportIncidents(format, scope, incidentStatus) {
    const params = new URLSearchParams();
    if (scope === 'live') params.set('scope', 'live');
    if (incidentStatus) params.set('status', incidentStatus);
    setActionError('');
    try {
      const query = params.toString();
      const response = await apiFetch(`/reports/${format}${query ? `?${query}` : ''}`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `secvanta-${scope === 'live' ? 'live-session' : 'incidents'}.${format}`;
      anchor.style.display = 'none';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 5000);
      actionRetry.current = null;
    } catch (e) {
      setActionError(e.message);
      actionRetry.current = () => exportIncidents(format, scope, incidentStatus);
    }
  }

  const incidentCount = incidents.filter(incident =>
    !['Resolved', 'False Positive'].includes(incident.status)).length;
  const visibleError = actionError || error || phaseError || externalError;
  const retry = () => {
    if (actionError && actionRetry.current) actionRetry.current();
    else if (error || phaseError) setRefreshToken(value => value + 1);
    else onRetryExternalError();
  };

  return <LiveShell
    status={status}
    feedCount={newCount}
    incidentCount={incidentCount}
    model={mlStatus?.model}
    onModeChange={onModeChange}
    onSignOut={onSignOut}
  >
    {view => view === 'live-overview' ? <Overview
      status={status}
      items={items}
      incidents={incidents}
      series={series}
      entities={entities}
      entityMinutes={entityMinutes}
      onEntityMinutes={setEntityMinutes}
      observations={observations}
      onOpenIncident={openIncident}
      onNavigateFeed={() => { window.location.hash = '#live-feed'; }}
      onPause={() => setPaused(value => !value)}
      paused={paused}
      busy={busy}
      onToggle={toggle}
      loading={loading}
      error={visibleError}
      onRetry={retry}
      mlStatus={mlStatus}
      aiStatus={aiStatus}
    /> : view === 'live-feed' ? <LiveFeed
      items={items}
      paused={paused}
      newCount={newCount}
      newIds={newIds}
      loading={loading}
      error={visibleError}
      onRetry={retry}
      onTogglePause={() => setPaused(value => !value)}
      onOpenIncident={openIncident}
    /> : view === 'live-incidents' ? <LiveIncidents
      liveIncidents={liveIncidents}
      allIncidents={incidents}
      scope={incidentScope}
      onScopeChange={setIncidentScope}
      onOpenIncident={openIncident}
      onExport={exportIncidents}
      loading={loading}
      error={visibleError}
      onRetry={retry}
    /> : view === 'live-sources' ? <Sources
      status={status}
      loading={loading}
      error={visibleError}
      onRetry={retry}
      onNavigateSettings={() => { window.location.hash = '#live-settings'; }}
      mlStatus={mlStatus}
    /> : view === 'live-entities' ? <TopEntities
      entities={entities}
      minutes={entityMinutes}
      onMinutes={setEntityMinutes}
      apiFetch={apiFetch}
      loading={loading}
      error={visibleError}
      onRetry={retry}
    /> : view === 'live-settings' ? <LiveSettings
      status={status}
      onSave={saveConfig}
      onToggle={toggle}
      busy={busy}
      saving={configBusy}
      error={visibleError}
      onRetry={retry}
      mlStatus={mlStatus}
      aiStatus={aiStatus}
    /> : <AiPlaceholder mlStatus={mlStatus} aiStatus={aiStatus} anomalies={anomalies}
      anomaliesAvailable={anomaliesAvailable} loading={loading}
      error={visibleError} onRetry={retry} onToggleAuto={toggleAuto} onSeed={seedBaseline}
      busy={configBusy} onOpenIncident={openIncident} />}
  </LiveShell>;
}
