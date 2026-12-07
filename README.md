<h1 align="center">
  📧 Remix Auth TOTP
</h1>

<div align="center">
  <p>
    A <strong>Time-Based One-Time Password (TOTP) Authentication Strategy</strong> for <a href="https://github.com/sergiodxa/remix-auth">Remix Auth</a> that implements <strong>Email-Code & Magic-Link Authentication</strong> in your application.
  </p>
</div>

<div align="center">
  <p>
    <a href="https://github.com/dev-xo/remix-auth-totp/tree/main/docs#getting-started"><strong>Get Started »</strong></a>
    <br/><br/>
  </p>
</div>

```
npm install remix-auth-totp
```

[![CI](https://img.shields.io/github/actions/workflow/status/dev-xo/remix-auth-totp/main.yml?label=Build)](https://github.com/dev-xo/remix-auth-totp/actions/workflows/main.yml)
[![Release](https://img.shields.io/npm/v/remix-auth-totp.svg?&label=Release)](https://www.npmjs.com/package/remix-auth-totp)
[![License](https://img.shields.io/badge/License-MIT-brightgreen.svg)](https://github.com/dev-xo/remix-auth-totp/blob/main/LICENSE)

## Features

- **⭐ Remix & React Router v7** - Out of the box support.
- **📧 Built-In Magic Links** - One-click authentication.
- **⛅ Cloudflare Support** - Cloudflare compatibility.
- **🔐 Time-based codes** - Uses encrypted sign-in challenges.
- **🚀 Remix Auth Foundation** - Built on a solid foundation.

## Getting Started

Please, read the [Getting Started Documentation](https://github.com/dev-xo/remix-auth-totp/tree/main/docs#remix-auth-totp-documentation) in order to set up **Remix Auth TOTP** in your application.

## Upgrading to 5.0.0

Replace `magicLinkPath` with `magicLinkUrl`, the full public HTTPS URL of your verification route, such as `https://app.example.com/auth/verify`. The strategy uses this trusted URL for every emailed sign-in link.

For code-only sign-in, set `magicLinkUrl: false` and include the link in `sendTOTP` emails only when `magicLink` is present. Users with a pending magic link from before the upgrade need to request a new one. [Strategy setup](./docs/README.md#strategy-instance)

## Support

If you found **Remix Auth TOTP** helpful, consider supporting it with a ⭐ [Star](https://github.com/dev-xo/remix-auth-totp).

### Acknowledgments

Special thanks to some amazing contributors:

- [@w00fz](https://github.com/w00fz) for implementing the **Magic Link** feature
- [@mw10013](https://github.com/mw10013) for adding **Cloudflare Support**, shipping `v2` and `v3` releases, and their continued dedication
- [@CyrusVorwald](https://github.com/CyrusVorwald) for the `v4` release and React Router v7 compatibility

## Sponsors

Huge thanks to our sponsors who makes it possible to maintain and improve Remix Auth TOTP! 🙌

<table width="100%">
  <tr height="187px">
    <td align="center" width="33%">
      <a href="https://launch.arcjet.com/hdXzPbO" target="_blank">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="https://arcjet.com/logo/arcjet-dark-lockup-voyage-horizontal.svg">
          <img src="https://arcjet.com/logo/arcjet-light-lockup-voyage-horizontal.svg" alt="Arcjet">
        </picture>
      </a>
    </td>
     <td align="center" width="33%">
      <a href="https://www.convex.dev/?utm_source=remix-saas-github" target="_blank">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="https://static.convex.dev/logo/convex-logo-light.svg">
          <source media="(prefers-color-scheme: light)" srcset="https://static.convex.dev/logo/convex-logo.svg">
          <img alt="Convex" src="https://static-http.s3.amazonaws.com/logo/convex-logo.svg">
        </picture>
      </a>
    </td>
    <td align="center" width="33%">
      <a href="mailto:devxo@mail.com">
        Support us!<br />💝
      </a>
    </td>
  </tr>
</table>
