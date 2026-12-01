# PASSGUARD AI — Smart Password Security Analyzer

https://passguard-ai-brown.vercel.app/ -Link

A responsive, browser-only password analyzer and cryptographic password generator. Password analysis and generation run locally; the app does not save passwords, use browser storage, or make external network requests. Chart.js is bundled locally; its license is in `assets/CHARTJS-LICENSE.md`.

## Run in VS Code

1. Open this folder in VS Code.
2. Install the **Live Server** extension if it is not already installed.
3. Right-click `index.html` and choose **Open with Live Server**.
4. The dashboard opens on a local address, usually `http://127.0.0.1:5500`.

The charts run from a local Chart.js bundle and do not require a CDN or external network access. The generator uses the browser Web Crypto API; use localhost/Live Server or another secure context.

## Features

- Live strength score, gauge, character composition, and estimated entropy.
- Offline checks for a small set of common passwords/words, sequences, repeats, keyboard runs, and common substitutions.
- Contextual recommendations and an explicitly illustrative crack-time estimate.
- Configurable 12–64 character password generator using `crypto.getRandomValues`, with copy support.
- Accessible labels, keyboard focus states, reduced-motion support, and mobile layouts.

## Tests

With Node.js installed, run `npm test` from the project folder. Tests cover empty analysis, character composition, pattern detection, entropy calculations, and generator output/validation.

## Limitations

Scores and entropy are estimates, not formal security proofs. The entropy calculation assumes characters were chosen uniformly at random; human-selected passwords are generally more predictable. Word and common-password checks use a deliberately small built-in list, not a comprehensive or current breach database. Crack-time figures assume an illustrative 10 billion guesses per second and exhaustive search; actual attacks vary widely. Do not enter a password into any website unless you trust it.
