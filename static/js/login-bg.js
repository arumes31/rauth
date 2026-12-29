// Sign-in background. Pick another look in the local studio and paste its config here: docs/background.md.
RauthBackground.mount('#matrix-bg', {
    reducedMotion: 'ignore', // login.js already honours the system setting
    foregroundCanvas: '#fg-bleed',
    foregroundTarget: '.card',
    layers: [
        { preset: 'cipher-sigil-orrery', opacity: 0.85, speed: 0.7 },
        { preset: 'curl-noise-mercury', blend: 'lighter', opacity: 0.45, driftOffset: 0.35 },
        { preset: 'packet-shatter', blend: 'color-dodge', opacity: 0.7, speed: 1.2, driftOffset: 0.7 },
    ],
});
