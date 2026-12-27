import React, {useCallback, useEffect, useRef, useState} from 'react';
import photos from './apps/photos.svg';
import clock from './apps/clock.svg';
import memos from './apps/memos.svg';
import contacts from './apps/contacts.svg';
import {BUSY, CHANGED, REFUSED, SIGNED_OUT, decideConnection, readConnections, withdrawConnections} from './api.js';

// Official icons from GoreeCloud/brand-assets, unchanged. Another app shows a plain sign.
const APPS = {'urn:goreecloud:photos': photos, 'urn:goreecloud:clock': clock, 'urn:goreecloud:memos': memos, 'urn:goreecloud:contacts': contacts};
const SHIELD = 'M12 2 4 5v6c0 5 3.3 8.5 8 11 4.7-2.5 8-6 8-11V5z';
const PLACES = {
  frame: 'M11 13h22v18H11zM15 27l5-6 4 4 3-3 2.5 5M27.5 18h.01',
  light: 'M22 9v7M13 26a9 9 0 0 1 18 0zM19 26v2.5a3 3 0 0 0 6 0V26',
  display: 'M10 13h24v15H10zM18 33h8M22 28v5',
  chime: 'M15 28V21a7 7 0 0 1 14 0v7l2 2H13zM20 33.5h4',
  phone: 'M16 9h12v26H16zM21 31h2',
  computer: 'M12 12h20v14H12zM8 31h28',
  service: 'M11 12h22v8H11zM11 24h22v8H11zM15 16h.01M15 28h.01',
};

const sameDay = (a, b) => a.toDateString() === b.toDateString();
function day(at) {
  const when = new Date(at), now = new Date();
  if (sameDay(when, now)) return 'today';
  return 'on ' + when.toLocaleDateString([], {month: 'long', day: 'numeric', ...(when.getFullYear() !== now.getFullYear() && {year: 'numeric'})});
}

export const moment = at => {
  const when = new Date(at), time = when.toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'});
  return (sameDay(when, new Date()) ? 'Today' : when.toLocaleDateString([], {month: 'long', day: 'numeric', ...(when.getFullYear() !== new Date().getFullYear() && {year: 'numeric'})})) + ', ' + time;
};

const live = c => c.allowed && !c.paused;
function stateOf(c) {
  if (c.allowed) return c.paused ? 'Allowed, but paused on the server. Nothing is sent' : 'Allowed';
  if (!c.described) return 'Not described yet, so you cannot allow it';
  switch (c.last_event) {
    case 'withdrawn': return `You withdrew this ${day(c.last_at)}`;
    case 'changed': return 'Changed. Read it again';
    case 'turned_off': return 'Switched off on the server';
    default: return 'Off until you decide';
  }
}
const waiting = c => !c.allowed && c.last_event !== 'withdrawn';

// The line from an app to a place. It passes the shield only when the person allows it.
function Line({connection: c}) {
  return <div className="line" data-allowed={c.allowed} data-live={live(c)} aria-hidden="true">
    {APPS[c.source] ? <img src={APPS[c.source]} alt=""/> : <svg className="line__app" viewBox="0 0 44 44"><rect width="44" height="44" rx="12"/><path d="M13 13h7v7h-7zM24 13h7v7h-7zM13 24h7v7h-7zM24 24h7v7h-7z"/></svg>}
    <span className="line__in"/>
    <svg className="line__shield" viewBox="2 0 20 24"><path className="line__plate" d={SHIELD}/><path className="line__tick" d="M8.3 11.8l2.6 2.7 4.9-5.3"/></svg>
    <span className="line__out"><span/></span>
    <svg className="line__place" viewBox="0 0 44 44"><circle cx="22" cy="22" r="22"/><path d={PLACES[c.place_kind] ?? PLACES.service}/></svg>
  </div>;
}

function Ask({connection: c, busy, onCancel, onAllow}) {
  const dialog = useRef(null);
  const [read, setRead] = useState(false);
  useEffect(() => {
    const node = dialog.current;
    node.showModal();
    return () => node.close();
  }, []);
  const copy = c.kept_hours <= 24 ? 'one day' : c.kept_hours <= 48 ? 'two days' : `${Math.ceil(c.kept_hours / 24)} days`;
  return <dialog ref={dialog} className="gc-dialog sheet" aria-labelledby="ask-title" onCancel={event => {event.preventDefault(); if (!busy) onCancel();}}>
    <div className="review" role="group" aria-labelledby="ask-title" tabIndex="0">
      <h2 id="ask-title" className="gc-section-title">Let {c.app} send to {c.place}?</h2>
      <dl className="sheet__terms">
        <div><dt>What</dt><dd>{c.what}</dd></div>
        <div><dt>Where</dt><dd>{c.destination}</dd></div>
        <div><dt>When</dt><dd>{c.when}</dd></div>
        <div><dt>Kept</dt><dd>Relay deletes its copy within {copy}. {c.kept}</dd></div>
      </dl>
      <p className="soft">You can withdraw this at any time. If the place or the content changes, it switches off and you are asked again.</p>
    </div>
    <div className="sheet__answer">
      <label className="gc-check"><input type="checkbox" checked={read} disabled={busy} onChange={event => setRead(event.target.checked)}/><span>I read this and want to allow it.</span></label>
      <div className="sheet__buttons">
        <button type="button" className="gc-button gc-button--outline gc-button--lg" disabled={busy} onClick={onCancel}>Not now</button>
        <button type="button" className="gc-button gc-button--lg" disabled={busy || !read} onClick={onAllow}>Allow</button>
      </div>
    </div>
  </dialog>;
}

// Reads and changes one person's connections. Relay may be away while the rest of
// the page works, so this keeps its own state. After a failure it shows a fresh
// reading or nothing, never an assumed permission.
export function useConnections(session, onSignedOut) {
  const token = session?.mode === 'signed-in' && session.connections ? session.token : null;
  const [state, setState] = useState({data: null, away: false, busy: false, message: '', error: null});
  const current = useRef(token);
  current.current = token;
  const run = useCallback(async (action, message, onError) => {
    if (!token) return false;
    const put = change => {if (current.current === token) setState(old => ({...old, ...change}));};
    put({busy: true, message: '', error: null});
    try {
      put({data: await action(token), away: false, message});
      return true;
    } catch (failure) {
      if (failure.code === SIGNED_OUT) {
        onSignedOut();
        return false;
      }
      const error = failure.code === BUSY ? {text: 'Too many requests. Wait a few seconds, then try again.'}
        : failure.code === REFUSED ? {text: 'This page was out of date, so nothing was changed. Load it again.'} : onError?.(failure) ?? null;
      try {put({data: await readConnections(), away: false, error});} catch {put({data: null, away: true, error: null});}
      return false;
    } finally {
      put({busy: false});
    }
  }, [token, onSignedOut]);
  // Nobody's connections stay on screen for the next person.
  useEffect(() => setState({data: null, away: false, busy: false, message: '', error: null}), [token]);
  const refresh = useCallback(() => run(readConnections, ''), [run]);
  return {...state, on: token !== null, run, refresh};
}

const Art = ({away}) => <svg className={'rest' + (away ? ' rest--away' : '')} viewBox="0 0 358 200" aria-hidden="true" focusable="false">
  <path className="rest__line" d="M8 100H122M236 100H350"/>
  <g transform="translate(179 100) scale(7.2) translate(-12 -12)">{away ? <path className="rest__gone" d={SHIELD}/> : <><path className="far" d={SHIELD}/><path className="near" d="M12 2v20c4.7-2.5 8-6 8-11V5z"/></>}</g>
</svg>;

export function Connections({connections: {data, away, busy, message, error, run, refresh}}) {
  const [asked, setAsked] = useState(null);
  const [focus, setFocus] = useState(null);
  // The pressed button is replaced after a decision, so focus moves to its connection.
  useEffect(() => {
    if (busy || !focus) return;
    document.getElementById(focus)?.focus();
    setFocus(null);
  }, [busy, focus]);

  if (away) return <section className="quiet">
    <Art away/>
    <h2 className="gc-section-title">Your connections cannot be shown</h2>
    <p className="soft">The service does not answer. Nothing new is allowed meanwhile. What you allowed earlier may still be sent.</p>
    <button type="button" className="gc-button gc-button--lg" disabled={busy} onClick={refresh}>Try again</button>
    <p className="soft">To stop something now, ask the person who runs your server.</p>
  </section>;
  if (!data) return <p role="status" className="status">Checking…</p>;
  const list = data.connections, allowed = list.filter(c => c.allowed).length;
  if (list.length === 0) return <section className="quiet">
    <Art/>
    <h2 className="gc-section-title">Nothing to decide</h2>
    <p className="soft">No app asks to send anything about you to another place. New requests appear here, switched off.</p>
  </section>;

  const unsure = {text: 'This decision could not be confirmed. Check the current state below.'};
  const allow = async c => {
    await run(token => decideConnection(token, c, true), `${c.app} may send to ${c.place}.`,
      failure => (failure.code === CHANGED ? {strong: `${c.app} to ${c.place} changed while you looked.`, text: 'Nothing was allowed. Read it again before you decide.'} : unsure));
    setAsked(null);
    setFocus('connection-' + c.id);
  };
  const withdraw = async c => {
    await run(token => decideConnection(token, c, false), `${c.app} no longer sends to ${c.place}.`, () => unsure);
    setFocus('connection-' + c.id);
  };
  const everything = async () => {
    await run(withdrawConnections, 'No app sends anything to another place.', () => unsure);
    setFocus('view-title');
  };
  return <>
    <div className="intro">
    <p className="soft lead-in">What your apps may send to other places. Nothing is sent until you allow it.</p>
    <p role="status" className={message ? 'done' : 'sr-only'}>{busy ? 'Checking…' : message}</p>
    {error && <p role="alert" className="gc-alert notice"><span>{error.strong && <strong>{error.strong} </strong>}{error.text}</span></p>}
    <div className="row lead">
      <p className="count" aria-live="polite">{allowed === 0 ? 'Nothing is sent' : `${allowed} of ${list.length} allowed`}</p>
      {allowed > 0 && <button type="button" className="gc-button gc-button--outline" disabled={busy} onClick={everything}>Withdraw all</button>}
    </div>
    </div>
    <ul className="plain connections" aria-label="Connections">
      {list.map(c => <li key={c.id}>
        <div className="connection__way">
          <Line connection={c}/>
          <h2 className="gc-heading" id={'connection-' + c.id} tabIndex="-1"><span>{c.app}<span className="sr-only"> to </span></span><span>{c.place}</span></h2>
        </div>
        <div className="connection__choice">
          <div>
            <p>{c.what}</p>
            <p className="state" data-kind={live(c) ? 'on' : waiting(c) ? 'waiting' : c.allowed ? 'paused' : 'off'}>{stateOf(c)}</p>
          </div>
          {c.allowed
            ? <button key="withdraw" type="button" className="gc-button gc-button--outline" disabled={busy} aria-describedby={'connection-' + c.id} onClick={() => withdraw(c)}>Withdraw</button>
            : <button key="review" type="button" className="gc-button" disabled={busy || !c.described} aria-describedby={'connection-' + c.id} onClick={() => setAsked(c)}>Review</button>}
        </div>
      </li>)}
    </ul>
    {asked && <Ask connection={asked} busy={busy} onCancel={() => {setAsked(null); setFocus('connection-' + asked.id);}} onAllow={() => allow(asked)}/>}
  </>;
}

const EVENTS = {
  requested: ['New request, switched off', false], allowed: ['You allowed a connection', true], withdrawn: ['You withdrew a connection', false],
  changed: ['Something changed, so it was switched off', false], paused: ['Paused on the server', null], resumed: ['Ready on the server', null],
  turned_on: ['Allowed on the server, not by you', true], turned_off: ['Switched off on the server', false], removed: ['Connection ended', false],
};
// Entries for the activity page, in one form with the choices.
export const connectionActivity = data => (data?.activity ?? []).map(e => {
  const [title, granted] = EVENTS[e.event] ?? ['Something changed', null];
  return {key: 'connection-' + e.id, title, granted, who: `${e.app} to ${e.place}`, at: e.at};
});

export function Mark({granted}) {
  return <svg className="mark" data-granted={String(granted)} viewBox="2 0 20 24" aria-hidden="true"><path d={SHIELD}/></svg>;
}
