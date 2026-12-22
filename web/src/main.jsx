import React, {useCallback, useEffect, useRef, useState} from 'react';
import {createRoot} from 'react-dom/client';
import {iconSvg} from '@goreecloud/ui/foundation';
import '@goreecloud/ui/tokens.css';
import '@goreecloud/ui/components.css';
import './preview.css';
import {CHANGED, explain, readChoices, recordChoice, withdrawAll} from './api.js';

const VIEWS = [['choices', 'Choices'], ['activity', 'Activity'], ['about', 'About']];
const viewFromHash = () => VIEWS.find(([id]) => '#' + id === window.location.hash)?.[0] ?? 'choices';
const stateLabel = allowed => (allowed ? 'Allowed' : 'Off');

// Only fixed glyph names from the pinned GC UI package reach this component.
function Icon({name}) {
  return <span className="icon" aria-hidden="true" dangerouslySetInnerHTML={{__html: iconSvg(name)}}/>;
}

function State({allowed}) {
  return <span className={'gc-badge ' + (allowed ? 'gc-badge--positive' : '')}>{stateLabel(allowed)}</span>;
}

function Terms({item}) {
  return <dl className="gc-details-list">
    <dt>Information</dt><dd>{item.data}</dd>
    <dt>Recipient</dt><dd>{item.recipient}</dd>
    <dt>Retention</dt><dd>{item.retention}</dd>
    <dt>Notice version</dt><dd>{item.notice_version}</dd>
  </dl>;
}

function ImpactDialog({impact, busy, onCancel, onConfirm}) {
  const dialog = useRef(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const {report} = impact;
  useEffect(() => {
    const node = dialog.current;
    node.showModal();
    return () => node.close();
  }, []);
  return <dialog ref={dialog} className="gc-dialog" aria-labelledby="impact-title" onCancel={event => {event.preventDefault(); if (!busy) onCancel();}}>
    <h2 id="impact-title" className="gc-section-title">What would change</h2>
    <div className="review" role="group" aria-labelledby="impact-title" tabIndex="0">
      <p className="transition"><strong>{report.name}</strong><span><State allowed={report.allowed_before}/> <span aria-hidden="true">→</span><span className="sr-only">becomes</span> <State allowed={report.allowed_after}/></span></p>
      <p>{report.notice}</p>
      <Terms item={report}/>
      <h3 className="gc-heading">What stays the same</h3>
      <ul className="plain">
        {report.unaffected.map(other => <li key={other.id}>{other.name} stays {stateLabel(other.allowed).toLowerCase()}.</li>)}
        {!report.starts_processing && <li>No processing starts. This is a synthetic example.</li>}
        {!report.source_effect_observed && <li>No application has confirmed that it follows this choice.</li>}
      </ul>
    </div>
    <div className="answer">
      <label className="gc-check"><input type="checkbox" checked={acknowledged} disabled={busy} onChange={event => setAcknowledged(event.target.checked)}/><span>I read this notice and want to allow it.</span></label>
      <div className="gc-dialog__actions">
        <button type="button" className="gc-button gc-button--outline" disabled={busy} onClick={onCancel}>Cancel</button>
        <button type="button" className="gc-button" disabled={busy || !acknowledged} onClick={onConfirm}>Allow</button>
      </div>
    </div>
  </dialog>;
}

function Choices({snapshot, busy, onReview, onWithdraw, onWithdrawAll}) {
  const allowed = snapshot.purposes.filter(p => p.allowed).length;
  return <>
    <div className="row lead">
      <p className="count" aria-live="polite">{allowed === 0 ? 'Everything optional is off' : `${allowed} of ${snapshot.purposes.length} allowed`}</p>
      {allowed > 0 && <button type="button" className="gc-button gc-button--outline" disabled={busy} onClick={onWithdrawAll}>Withdraw all</button>}
    </div>
    <ul className="plain purposes" aria-label="Optional purposes">
      {snapshot.purposes.map(p => <li key={p.id}>
        <div className="row"><h2 className="gc-heading" id={'purpose-' + p.id} tabIndex="-1">{p.name}</h2><State allowed={p.allowed}/></div>
        <p>{p.notice}</p>
        <Terms item={p}/>
        {p.allowed
          ? <button type="button" className="gc-button gc-button--outline" disabled={busy} aria-describedby={'purpose-' + p.id} onClick={() => onWithdraw(p)}>Withdraw</button>
          : <button type="button" className="gc-button" disabled={busy} aria-describedby={'purpose-' + p.id} onClick={() => onReview(p)}>Review and allow</button>}
      </li>)}
    </ul>
  </>;
}

function Activity({snapshot}) {
  const {activity, activity_recorded: total} = snapshot;
  if (activity.length === 0) return <p className="empty">No choices recorded in this session.</p>;
  return <>
    <p className="gc-support">History only. It cannot turn a withdrawn choice back on.{Number(total) > activity.length && ` Showing the latest ${activity.length} of ${total}.`}</p>
    <ol className="plain purposes history" reversed start={Number(activity[0].sequence)} aria-label="Recorded choices">
      {activity.map(entry => <li key={entry.sequence}>
        <div className="row"><strong>{entry.name}</strong><span className={'gc-badge ' + (entry.granted ? 'gc-badge--positive' : '')}>{entry.granted ? 'Allowed' : 'Withdrawn'}</span></div>
        <p className="gc-support"><time dateTime={entry.recorded_at}>{new Date(entry.recorded_at).toLocaleTimeString()}</time> · {entry.source_effect === 'not_observed' ? 'Not confirmed by an application' : 'Application status unknown'}</p>
      </li>)}
    </ol>
  </>;
}

function About() {
  return <>
    <p className="gc-readable">This preview runs only on this computer with made-up purposes. It does not sign you in, read personal data, contact other services, or control real applications. Closing the server clears every choice.</p>
    <dl className="gc-details-list">
      <dt>Version</dt><dd>0.2.0 development preview</dd>
      <dt>Design system</dt><dd>GoreeCloud UI 1.1.0 (MIT)</dd>
      <dt>License</dt><dd>Apache-2.0</dd>
      <dt>Bugs and known issues</dt><dd>github.com/GoreeCloud/goreeshield/issues</dd>
      <dt>Security reports</dt><dd>Do not post vulnerability details in a public issue.</dd>
      <dt>Telemetry</dt><dd>None</dd>
    </dl>
  </>;
}

function App() {
  const [snapshot, setSnapshot] = useState(null);
  const [impact, setImpact] = useState(null);
  const [busy, setBusy] = useState(true);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [view, setView] = useState(viewFromHash);
  const [focusPurpose, setFocusPurpose] = useState(null);

  // Runs one request at a time. A failure never leaves an assumed permission on
  // screen: the page shows a fresh reading, or nothing when none is available.
  const run = useCallback(async (action, onError) => {
    setBusy(true); setError(''); setMessage('');
    try {
      await action();
    } catch (failure) {
      setImpact(null);
      setError(onError(failure));
      try {setSnapshot(await readChoices());} catch {setSnapshot(null);}
    } finally {
      setBusy(false);
    }
  }, []);
  const refresh = useCallback(() => run(async () => setSnapshot(await readChoices()), () => 'The local service is not responding. Your choices cannot be shown.'), [run]);

  useEffect(() => {refresh();}, [refresh]);
  useEffect(() => {
    const follow = () => setView(viewFromHash());
    window.addEventListener('hashchange', follow);
    return () => window.removeEventListener('hashchange', follow);
  }, []);
  // The button that was pressed is replaced after a choice, so focus moves to
  // the purpose it belonged to instead of falling back to the page.
  useEffect(() => {
    if (busy || !focusPurpose) return;
    document.getElementById(focusPurpose)?.focus();
    setFocusPurpose(null);
  }, [busy, focusPurpose]);

  const notRecorded = failure => (failure.code === CHANGED
    ? 'This choice changed since you reviewed it. Nothing was recorded. Review it again.'
    : 'This choice could not be confirmed. Check the current state below.');
  const review = purpose => run(async () => setImpact(await explain(snapshot, purpose.id, true)), notRecorded);
  const confirm = () => run(async () => {
    const {report, digest} = impact;
    setSnapshot(await recordChoice(snapshot, {purpose: report.purpose, notice_version: report.notice_version, grant: true, acknowledged: true, impact: digest}));
    setImpact(null);
    setMessage(`${report.name} is allowed.`);
    setFocusPurpose('purpose-' + report.purpose);
  }, notRecorded);
  const withdraw = purpose => run(async () => {
    setSnapshot(await recordChoice(snapshot, {purpose: purpose.id, notice_version: purpose.notice_version, grant: false, acknowledged: false}));
    setMessage(`${purpose.name} is off.`);
    setFocusPurpose('purpose-' + purpose.id);
  }, notRecorded);
  const everythingOff = () => run(async () => {
    setSnapshot(await withdrawAll(snapshot));
    setMessage('Every optional purpose is off.');
    setFocusPurpose('view-title');
  }, notRecorded);

  const title = VIEWS.find(([id]) => id === view)[1];
  return <div className="gc-content-first shell">
    <a className="gc-link-skip" href="#main" onClick={event => {event.preventDefault(); document.getElementById('main').focus();}}>Skip to content</a>
    <header className="gc-content-toolbar">
      <div className="identity"><Icon name="shield"/><strong>GoreeShield</strong></div>
      <nav aria-label="Privacy Center">{VIEWS.map(([id, label]) => <a key={id} href={'#' + id} aria-current={view === id ? 'page' : undefined}>{label}</a>)}</nav>
      <span className="gc-badge">Preview · made-up data</span>
    </header>
    <main id="main" className="gc-container content" tabIndex="-1">
      <div className="row"><h1 className="gc-title" id="view-title" tabIndex="-1">{title}</h1>{view !== 'about' && <button type="button" className="gc-button gc-button--quiet" onClick={refresh} disabled={busy}>Refresh</button>}</div>
      <p role="status" className="status">{busy ? 'Checking…' : message}</p>
      {error && <p role="alert" className="gc-alert" data-kind="negative">{error}</p>}
      {view === 'about' && <About/>}
      {view !== 'about' && !snapshot && !busy && <p className="empty">No permission is assumed while the service is unavailable.</p>}
      {view === 'choices' && snapshot && <Choices snapshot={snapshot} busy={busy} onReview={review} onWithdraw={withdraw} onWithdrawAll={everythingOff}/>}
      {view === 'activity' && snapshot && <Activity snapshot={snapshot}/>}
    </main>
    {impact && <ImpactDialog impact={impact} busy={busy} onCancel={() => setImpact(null)} onConfirm={confirm}/>}
  </div>;
}

createRoot(document.getElementById('root')).render(<App/>);
