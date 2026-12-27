import React, {useCallback, useEffect, useRef, useState} from 'react';
import {createRoot} from 'react-dom/client';
import '@goreecloud/ui/tokens.css';
import '@goreecloud/ui/components.css';
import './preview.css';
import './welcome.css';
import './connections.css';
import appIcon from './icon.svg';
import {Opening, Welcome} from './welcome.jsx';
import {Connections, Mark, connectionActivity, moment, useConnections} from './connections.jsx';
import {BUSY, CHANGED, REFUSED, SIGNED_OUT, explain, readChoices, readSession, recordChoice, signIn, signOut, withdrawAll} from './api.js';

const OUT_OF_DATE = 'This page was out of date, so nothing was changed. Check whose choices these are.';
const ALL_VIEWS = [['choices', 'Choices'], ['connections', 'Connections'], ['activity', 'Activity'], ['about', 'About']];
const VIEWS = ALL_VIEWS.filter(([id]) => id !== 'connections');
const SIGNED_OUT_VIEWS = [['choices', 'Sign in'], ['about', 'About']];
const SIGN_IN_FAILED = '#sign-in-failed';
const viewFromHash = () => ALL_VIEWS.find(([id]) => '#' + id === window.location.hash)?.[0] ?? 'choices';
const stateLabel = allowed => (allowed ? 'Allowed' : 'Off');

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
        {/* Separate keys: a reused button would fade between colors and be hard to read meanwhile. */}
        {p.allowed
          ? <button key="withdraw" type="button" className="gc-button gc-button--outline" disabled={busy} aria-describedby={'purpose-' + p.id} onClick={() => onWithdraw(p)}>Withdraw</button>
          : <button key="review" type="button" className="gc-button" disabled={busy} aria-describedby={'purpose-' + p.id} onClick={() => onReview(p)}>Review and allow</button>}
      </li>)}
    </ul>
  </>;
}

function Activity({snapshot, preview}) {
  const {activity, activity_recorded: total} = snapshot;
  if (activity.length === 0) return <p className="empty">No choices recorded{preview ? ' in this session' : ' yet'}.</p>;
  return <>
    <p className="gc-support">{preview
      ? <>History only. It cannot turn a withdrawn choice back on.{Number(total) > activity.length && ` Showing the latest ${activity.length} of ${total}.`}</>
      : 'The latest choice for each purpose. Earlier choices are not kept.'}</p>
    <ol className="plain purposes history" reversed start={Number(activity[0].sequence)} aria-label="Recorded choices">
      {activity.map(entry => <li key={entry.sequence}>
        <div className="row"><strong>{entry.name}</strong><span className={'gc-badge ' + (entry.granted ? 'gc-badge--positive' : '')}>{entry.granted ? 'Allowed' : 'Withdrawn'}</span></div>
        <p className="gc-support"><time dateTime={entry.recorded_at}>{new Date(entry.recorded_at).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'})}</time> · {entry.source_effect === 'not_observed' ? 'Not confirmed by an application' : 'Application status unknown'}</p>
      </li>)}
    </ol>
  </>;
}

// Choices and connections in one list, newest first.
function Log({snapshot, connections: {data, away}}) {
  const entries = [...connectionActivity(data), ...snapshot.activity.map(e => ({key: 'choice-' + e.sequence, title: e.granted ? 'You allowed a purpose' : 'You turned a purpose off', granted: e.granted, who: e.name, at: e.recorded_at}))]
    .sort((a, b) => new Date(b.at) - new Date(a.at));
  return <>
    <p className="soft lead-in log-intro">Your decisions and every change to your connections. Connections are kept for one year. For a purpose, only the latest choice is kept.</p>
    {away && <p role="alert" className="gc-alert notice"><span>Your connections cannot be shown right now, so they are missing here.</span></p>}
    {entries.length === 0 ? !away && data && <p className="empty">Nothing recorded yet.</p> : <ol className="plain log" aria-label="Recorded activity">
      {entries.map(e => <li key={e.key}><Mark granted={e.granted}/><div><strong>{e.title}</strong><span>{e.who}</span><time dateTime={e.at}>{moment(e.at)}</time></div></li>)}
    </ol>}
    {data?.activity_more && <p className="soft">Older entries are not shown.</p>}
  </>;
}

function About({preview}) {
  return <>
    <p className="gc-readable">{preview
      ? 'This preview runs only on this computer with made-up purposes. It does not sign you in, read personal data, contact other services, or control real applications. Closing the server clears every choice.'
      : 'Your choices are kept on this GoreeShield server and only you can see or change them here. The purposes are still made-up examples, so no real application follows them yet.'}</p>
    <dl className="gc-details-list">
      <dt>Version</dt><dd>0.4.0 development preview</dd>
      <dt>Design system</dt><dd>GoreeCloud UI 1.2.0 (MIT)</dd>
      <dt>License</dt><dd>Apache-2.0</dd>
      <dt>Bugs and known issues</dt><dd>github.com/GoreeCloud/goreeshield/issues</dd>
      <dt>Security reports</dt><dd>Do not post vulnerability details in a public issue.</dd>
      <dt>Telemetry</dt><dd>None</dd>
    </dl>
  </>;
}

function App() {
  const [session, setSession] = useState(null);
  const [snapshot, setSnapshot] = useState(null);
  const [impact, setImpact] = useState(null);
  const [busy, setBusy] = useState(true);
  const [opened, setOpened] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [chosen, setView] = useState(viewFromHash);
  const [failedSignIn] = useState(() => window.location.hash === SIGN_IN_FAILED);
  const [focusPurpose, setFocusPurpose] = useState(null);

  // Reads who is signed in, then their choices. Nobody's choices stay on screen
  // unless this succeeds.
  const load = useCallback(async () => {
    try {
      const current = await readSession();
      const choices = current.mode === 'signed-out' ? null : await readChoices();
      setSession(current); setSnapshot(choices);
    } catch (failure) {
      setSnapshot(null);
      throw failure;
    }
  }, []);

  // Runs one request at a time. A failure never leaves an assumed permission on
  // screen: the page shows a fresh reading, or nothing when none is available.
  const run = useCallback(async (action, onError) => {
    setBusy(true); setError(''); setMessage('');
    try {
      await action();
    } catch (failure) {
      setImpact(null);
      setError(failure.code === BUSY ? 'Too many requests. Wait a few seconds, then try again.'
        : failure.code === SIGNED_OUT ? 'You were signed out. Sign in again.'
        : onError(failure));
      try {await load();} catch {/* load already cleared the page */}
    } finally {
      setBusy(false);
    }
  }, [load]);
  const refresh = useCallback(() => run(load, () => 'The service is not responding. Your choices cannot be shown.'), [run, load]);

  const endHere = useCallback(() => run(async () => {throw Object.assign(new Error(SIGNED_OUT), {code: SIGNED_OUT});}, () => ''), [run]);
  const connections = useConnections(session, endHere);
  const view = chosen === 'connections' && session && !connections.on ? 'choices' : chosen;
  // Read them again each time the page or the activity opens.
  const {on: connected, refresh: readAgain} = connections;
  useEffect(() => {
    if (connected && (view === 'connections' || view === 'activity')) readAgain();
  }, [connected, view, readAgain]);

  useEffect(() => {
    if (failedSignIn) window.history.replaceState(null, '', '/');
    refresh().then(() => {setOpened(true); if (failedSignIn) setError(current => current || 'Sign-in did not finish. Try again.');});
  }, [refresh, failedSignIn]);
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
    : failure.code === REFUSED ? OUT_OF_DATE : 'This choice could not be confirmed. Check the current state below.');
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

  const startSignIn = another => run(async () => {
    const {next} = await signIn(session, another);
    window.location.assign(next);
  }, () => 'Sign-in could not start. Try again.');
  const endSession = () => run(async () => {
    await signOut(session);
    await load();
    setMessage('You are signed out of GoreeShield.');
    setFocusPurpose('view-title');
  }, failure => failure.code === REFUSED ? OUT_OF_DATE : 'Sign-out could not be confirmed. Close the browser if this device is shared.');

  const preview = session?.mode === 'preview';
  const signedOut = session?.mode === 'signed-out';
  const title = ALL_VIEWS.find(([id]) => id === view)[1];
  if (!opened && !session) return <Opening/>;
  if (view !== 'about' && (signedOut || !session)) return <Welcome session={session} busy={busy} message={message} error={error} onSignIn={startSignIn} onRetry={refresh}/>;
  return <div className="gc-content-first shell">
    <a className="gc-link-skip" href="#main" onClick={event => {event.preventDefault(); document.getElementById('main').focus();}}>Skip to content</a>
    <header className="gc-content-toolbar">
      <div className="identity"><img src={appIcon} alt="" width="36" height="36"/><strong>GoreeShield</strong></div>
      <nav aria-label="Privacy Center" className={connected ? 'four' : undefined}>{(signedOut || !session ? SIGNED_OUT_VIEWS : connected ? ALL_VIEWS : VIEWS).map(([id, label]) => <a key={id} href={'#' + id} aria-current={view === id ? 'page' : undefined}>{label}</a>)}</nav>
      {session?.mode === 'signed-in'
        ? <div className="account">
          {session.account && <span className="account-name" title={session.account}><span className="sr-only">Signed in as </span>{session.account}</span>}
          <button type="button" className="gc-button gc-button--outline gc-button--sm" disabled={busy} onClick={endSession}>Sign out</button>
        </div>
        : <span className="gc-badge">{preview ? 'Preview · made-up data' : 'Development'}</span>}
    </header>
    <main id="main" className={'gc-container content' + (view === 'connections' ? ' content--wide' : '')} tabIndex="-1">
      <div className="row"><h1 className="gc-title" id="view-title" tabIndex="-1">{title}</h1>{view !== 'about' && view !== 'connections' && <button type="button" className="gc-button gc-button--quiet" onClick={refresh} disabled={busy}>Refresh</button>}</div>
      {view !== 'connections' && <p role="status" className={connected && view === 'activity' && !message ? 'sr-only' : 'status'}>{busy ? 'Checking…' : message}</p>}
      {error && <p role="alert" className="gc-alert" data-kind="negative">{error}</p>}
      {view === 'about' && <About preview={preview}/>}
      {view !== 'about' && !snapshot && !busy && <p className="empty">No permission is assumed while the service is unavailable.</p>}
      {view === 'choices' && snapshot && <Choices snapshot={snapshot} busy={busy} onReview={review} onWithdraw={withdraw} onWithdrawAll={everythingOff}/>}
      {view === 'connections' && snapshot && <Connections connections={connections}/>}
      {view === 'activity' && snapshot && connected && <Log snapshot={snapshot} connections={connections}/>}
      {view === 'activity' && snapshot && !connected && <Activity snapshot={snapshot} preview={preview}/>}
    </main>
    {impact && <ImpactDialog impact={impact} busy={busy} onCancel={() => setImpact(null)} onConfirm={confirm}/>}
  </div>;
}

createRoot(document.getElementById('root')).render(<App/>);
