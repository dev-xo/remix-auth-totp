# Cloudflare

The strategy and its cryptography dependencies use the runtime's Web APIs. [Cloudflare Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/)

Store the 64-character hexadecimal `ENCRYPTION_SECRET`, the application `SESSION_SECRET`, and any email provider credentials as Cloudflare secrets. The Resend example uses `RESEND_API_KEY` and a configured `AUTH_EMAIL_FROM` sender address. Pass the secrets from your bindings into the strategy, session storage, and email sender when adapting the Node.js example. [Strategy setup](./README.md#strategy-instance) · [Cloudflare bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/)

In the React Router Workers integration, bindings are available in loaders and actions through `context.cloudflare.env`. If your email sender or user lookup needs a binding, capture it when building the strategy for that request. Call `authenticator.authenticate('TOTP', request)` and return any redirect response to the browser. The strategy's callbacks receive the Fetch `Request`. [Cloudflare's React Router guide](https://developers.cloudflare.com/workers/framework-guides/web-apps/react-router/)

If you use Cloudflare KV for application sessions, create the KV-backed session storage separately and use it in the verification callback to commit the authenticated user session.
