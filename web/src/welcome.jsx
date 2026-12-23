import React from 'react';
import appIcon from './icon.svg';

// The sign-in artwork: a lens lights the page, the shield blocks it, and the
// words stand in the shield's shadow beside the things it hides. Original,
// drawn by hand from the shapes of the approved app icon. It is part of the
// page, so nothing has to load and nothing comes from another site.
const SHIELD = 'M12 2 4 5v6c0 5 3.3 8.5 8 11 4.7-2.5 8-6 8-11V5z';

const Photo = props => <g {...props}>
  <rect className="frame" x="-82" y="-66" width="164" height="132" rx="14"/>
  <path className="sky" d="M-68-46a6 6 0 0 1 6-6H62a6 6 0 0 1 6 6V46a6 6 0 0 1-6 6H-62a6 6 0 0 1-6-6Z"/>
  <circle className="gold" cx="-34" cy="-20" r="15"/>
  <path className="iris" d="M-68 34-24-2 6 24 30 4 68 38V46a6 6 0 0 1-6 6H-62a6 6 0 0 1-6-6Z"/>
</g>;
const Message = props => <g {...props}>
  <path className="coral" d="M-60-42H60A18 18 0 0 1 78-24V20A18 18 0 0 1 60 38H-22L-50 62V38H-60A18 18 0 0 1-78 20V-24A18 18 0 0 1-60-42Z"/>
  <path className="lines" d="M-48-16H40M-48 10H8"/>
</g>;
const Place = props => <g {...props}>
  <path className="gold" d="M0 46C-26 14-40-4-40-26A40 40 0 0 1 40-26C40-4 26 14 0 46Z"/>
  <circle className="umber" cy="-26" r="14"/>
</g>;
const Lens = ({x, y, ...props}) => <g {...props}>
  <circle className="body" r="196"/><circle className="ring" r="172"/><circle className="glass" r="136"/>
  <g transform={`translate(${x} ${y})`}>
    <circle className="iris" r="94"/><circle className="glass" cx={x / 2} cy={y / 2} r="50"/><circle className="ring" cx="-46" cy="-52" r="25"/>
  </g>
</g>;

function Scene({name, box, beam, shade, shield, lens, children}) {
  return <svg className={'scene scene--' + name} viewBox={box} aria-hidden="true" focusable="false">
    <clipPath id={'shade-' + name}><path d={shade}/></clipPath>
    <path className="beam" d={beam}/><path className="shade" d={shade}/>
    {children}
    <g clipPath={`url(#shade-${name})`}><path className="gap" transform={shield} d={SHIELD}/></g>
    <g transform={shield}><path className="far" d={SHIELD}/><path className="near" d="M12 2v20c4.7-2.5 8-6 8-11V5z"/></g>
    <Lens {...lens}/>
  </svg>;
}

// Light from the right on a wide window, from above on a phone.
const Artwork = () => <>
  <Scene name="wide" box="-1630 -450 1700 900" beam="M0 0-1753-3595-8000 0-1753 3595Z" shade="M-388 155-3715 1484-3700-1521-264-108Z"
    shield="translate(-388 0) scale(15.5) translate(-12 -12)" lens={{x: -16, y: 0}}>
    <Photo transform="translate(-566 -70) rotate(-8) scale(1.12)"/>
    <Place transform="translate(-622 92) scale(1.1)"/>
    <Message transform="translate(-520 118) rotate(6) scale(.98)"/>
  </Scene>
  <Scene name="tall" box="-195 -30 390 330" beam="M0 0 2911 726 0 6000-2911 726Z" shade="M59 144 1139 2775-1139 2775-59 144Z"
    shield="translate(0 196) scale(7.4) translate(-12 -12)" lens={{x: 0, y: 16, transform: 'scale(.47)'}}>
    <Photo transform="translate(-60 240) rotate(-9) scale(.5)"/>
    <Message transform="translate(63 246) rotate(6) scale(.5)"/>
  </Scene>
</>;

// Everything a person sees before their choices open. Without a session the
// service has not answered, so there is nothing to sign in to yet.
export function Welcome({session, busy, message, error, onSignIn, onRetry}) {
  return <div className="welcome">
    <Artwork/>
    <main id="main" className="welcome__text">
      <p className="welcome__name"><img src={appIcon} alt="" width="52" height="52"/><strong>GoreeShield</strong><span className="gc-badge">Development</span></p>
      <h1 id="view-title" tabIndex="-1">You decide what others see</h1>
      <p className="welcome__lead">Your choices stay on this GoreeShield server. Everything optional is off until you allow it.</p>
      <p role="status" className={message ? 'welcome__status' : 'sr-only'}>{busy ? 'Checking…' : message}</p>
      {error && <p role="alert" className="gc-alert" data-kind="negative">{error}</p>}
      {session
        ? <>
          <button type="button" className="gc-button gc-button--lg" disabled={busy} onClick={() => onSignIn(false)}>Sign in with Identity</button>
          <p className="gc-support">You sign in on the GoreeCloud Identity page. GoreeShield never sees your password.</p>
        </>
        : <button type="button" className="gc-button gc-button--lg" disabled={busy} onClick={onRetry}>Try again</button>}
      <div className="welcome__more">
        {session && <button type="button" className="text-link" disabled={busy} onClick={() => onSignIn(true)}>Use another account</button>}
        {session?.identity_sign_out && <a className="text-link" href={session.identity_sign_out}>Sign out of Identity</a>}
        <a className="text-link" href="#about">About</a>
      </div>
    </main>
  </div>;
}

// The first moment, before the page knows whether somebody is signed in.
export function Opening() {
  return <main id="main" className="opening"><img src={appIcon} alt="" width="72" height="72"/><p role="status">Opening GoreeShield…</p></main>;
}
