// The look of the sign-in background. A file of its own, because the CSP forbids inline scripts. Loaded after rauth-bg.js.
RauthBackground.mount('#matrix-bg', {
    reducedMotion: 'ignore', // login.js already honours the system setting
    interactive: false, // no reaction to the pointer or to clicks
    foregroundCanvas: '#fg-bleed',
    foregroundTarget: '.card',
    overflow: { trailDecay: 0.85 },
    layers: [
        { preset: 'plasma-veins', opacity: 0.8, driftOffset: 0.36, drift: 'blood-to-ember', scale: 0.55 },
        { preset: 'crimson-nebula', opacity: 0.31, driftOffset: 0.28, drift: 'red-spectrum', scale: 0.6 },
    ],
});
