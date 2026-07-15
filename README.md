# ShrimpCity

A small, self-contained illustrative web toy — a playful "SimCity for the first mile
of shrimp production."

**This page is password-gated.** `index.html` contains only AES-256-GCM ciphertext; the
password decrypts it in the browser (Web Crypto, no libraries, works fully offline).

## Rebuild after editing

The plaintext source is kept privately and is **not** committed to this public repo.
Regenerate the encrypted page from it with:

```
SC_PW='your-password' node build-encrypt.js source.html index.html
```
