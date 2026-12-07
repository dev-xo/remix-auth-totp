# Remix Auth TOTP Documentation

Welcome to the Remix Auth TOTP Documentation!

## List of Contents

- 🏁 [Getting Started](https://github.com/dev-xo/remix-auth-totp/tree/main/docs#getting-started) - Quick setup guide.
- ⚙️ [Customization](https://github.com/dev-xo/remix-auth-totp/blob/main/docs/customization.md) - Configuration options.
- ☁️ [Cloudflare](https://github.com/dev-xo/remix-auth-totp/blob/main/docs/cloudflare.md) - Cloudflare Workers setup.

## Getting Started

Pass a `sendTOTP` callback to `TOTPStrategy` to deliver the sign-in code and optional magic link.

In an existing React Router v7 framework app, install the packages used by this guide.

```bash
npm install remix-auth-totp remix-auth@^5.0.0 @mjackson/headers
```

An application that already uses Remix Auth 4.1 or later in the 4.x line can keep it and use the [Remix Auth 4 registration](#strategy-instance) below.

The authentication flow is simple:

1. User enters their email.
2. User receives a one-time code via email.
3. User submits the code or clicks magic link.
4. Code is validated and user is authenticated.
   <br />

> [!NOTE]
> On Node.js, use Node 20 or later. For Remix v2 on Node.js, import session storage, redirects, and route argument types from `@remix-run/node`. Import forms and hooks from `@remix-run/react` and use Remix's route conventions.

Enter the code or open the link in the browser that requested it. The strategy needs the pending challenge cookie to complete sign-in.

## Email Service

This example uses Resend. Set `RESEND_API_KEY` and `AUTH_EMAIL_FROM` in your server environment. Use a sender address on a domain you've verified with Resend. You can substitute your own email service by implementing the same `sendTOTP` callback. [Resend email API](https://resend.com/docs/api-reference/emails/send-email)

```ts
// app/lib/email.server.ts
import type { SendTOTP } from 'remix-auth-totp'

const apiKey = process.env.RESEND_API_KEY
const from = process.env.AUTH_EMAIL_FROM
if (!apiKey || !from) {
  throw new Error('RESEND_API_KEY and AUTH_EMAIL_FROM are required.')
}

export const sendSignInEmail: SendTOTP = async ({ email, code, magicLink }) => {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [email],
      subject: 'Your sign-in code',
      text: `Your code is ${code}.${magicLink ? `\n\nSign-in link\n${magicLink}` : ''}`,
    }),
  })
  if (!response.ok) throw new Error('Could not send sign-in email.')
}
```

## Session Storage

Use signed session storage for the authenticated user. The strategy manages the temporary TOTP challenge separately. Generate a dedicated value for `SESSION_SECRET` with `openssl rand -hex 32`.

```ts
// app/lib/auth-session.server.ts
import { createCookieSessionStorage } from 'react-router'

const sessionSecret = process.env.SESSION_SECRET
if (!sessionSecret) throw new Error('SESSION_SECRET is required.')

export const sessionStorage = createCookieSessionStorage({
  cookie: {
    name: '_auth',
    sameSite: 'lax',
    path: '/',
    httpOnly: true,
    secrets: [sessionSecret],
    secure: process.env.NODE_ENV === 'production',
  },
})

export const { getSession, commitSession, destroySession } = sessionStorage
```

## Strategy Instance

Generate a 64-character hexadecimal encryption key locally with `openssl rand -hex 32`. Store it as `ENCRYPTION_SECRET` in your server environment.

Set `magicLinkUrl` to the public HTTPS address of your verification route. For local development, use a loopback URL such as `http://localhost:5173/auth/verify`. Set `magicLinkUrl: false` to use only typed codes.

```ts
// app/lib/auth.server.ts
import { Authenticator } from 'remix-auth'
import { TOTPStrategy } from 'remix-auth-totp'
import { redirect } from 'react-router'
import { sendSignInEmail } from '~/lib/email.server'
import { getSession, commitSession } from '~/lib/auth-session.server'

type User = {
  email: string
}

const secret = process.env.ENCRYPTION_SECRET
if (!secret) throw new Error('ENCRYPTION_SECRET is required.')

const strategy = new TOTPStrategy<User>(
  {
    secret,
    cookieOptions: process.env.NODE_ENV === 'production' ? { secure: true } : {},
    emailSentRedirect: '/auth/verify',
    magicLinkUrl: 'https://app.example.com/auth/verify',
    successRedirect: '/dashboard',
    failureRedirect: '/auth/verify',
    sendTOTP: sendSignInEmail,
  },
  async ({ email, request }) => {
    const session = await getSession(request.headers.get('Cookie'))
    session.set('user', { email })

    throw redirect('/dashboard', {
      headers: { 'Set-Cookie': await commitSession(session) },
    })
  },
)

export const authenticator = new Authenticator({ strategies: { TOTP: strategy } })
```

For Remix Auth 4.x, replace the final registration line with these two lines.

```ts
export const authenticator = new Authenticator<User>()
authenticator.use(strategy)
```

The `verify` callback receives the recipient authenticated by the encrypted challenge. Use that email to look up or create your user before committing the signed application session. If the upgrade interrupts a sign-in, have the user request a fresh code or magic link.

## Auth Routes

Add these entries to your existing route configuration.

```ts
// app/routes.ts
import { route, type RouteConfig } from '@react-router/dev/routes'

export default [
  route('auth/login', 'routes/login.tsx'),
  route('auth/verify', 'routes/verify.tsx'),
  route('auth/logout', 'routes/logout.tsx'),
  route('dashboard', 'routes/dashboard.tsx'),
] satisfies RouteConfig
```

Serve sign-in and verification on the same public host so the browser sends the challenge cookie when the user opens the link.

### `login.tsx`

This route is used to handle the login form submission.

```tsx
// app/routes/login.tsx
import { redirect } from 'react-router'
import { useFetcher } from 'react-router'
import type { Route } from './+types/login'
import { getSession } from '~/lib/auth-session.server'
import { authenticator } from '~/lib/auth.server'

export async function loader({ request }: Route.LoaderArgs) {
  // Check for existing session.
  const session = await getSession(request.headers.get('Cookie'))
  const user = session.get('user')

  // If the user is already authenticated, redirect to your authenticated route.
  if (user) return redirect('/dashboard')

  return null
}

export async function action({ request }: Route.ActionArgs) {
  try {
    // Authenticate the user via TOTP (Form submission).
    return await authenticator.authenticate('TOTP', request)
  } catch (error) {
    // The error from TOTP includes the redirect Response with the cookie.
    if (error instanceof Response) {
      return error
    }

    // For other errors, return with error message.
    console.log('error', error)

    return {
      error: 'An error occurred during login. Please try again.',
    }
  }
}

export default function Login() {
  const fetcher = useFetcher()
  const isSubmitting = fetcher.state !== 'idle' || fetcher.formData != null
  const errors = fetcher.data?.error

  return (
    <div style={{ display: 'flex', flexDirection: 'column' }}>
      {/* Form. */}
      <fetcher.Form method="POST">
        <input
          type="email"
          name="email"
          placeholder="Insert email .."
          disabled={isSubmitting}
          required
        />
        <button type="submit">Send Code</button>
      </fetcher.Form>

      {/* Errors Handling. */}
      {errors && <p>{errors}</p>}
    </div>
  )
}
```

### `verify.tsx`

This route is used to handle the TOTP verification form submission.

Use `@mjackson/headers` to read the challenge cookie's error message for display. Pass the strategy's redirect response back to the browser so it receives the application session cookie and the updated challenge cookie.

```tsx
// app/routes/verify.tsx
import { Link, redirect, useLoaderData } from 'react-router'
import { Cookie } from '@mjackson/headers'
import { useFetcher } from 'react-router'
import type { Route } from './+types/verify'
import { getSession } from '~/lib/auth-session.server'
import { authenticator } from '~/lib/auth.server'

/**
 * Loader function that checks if the user is already authenticated.
 * - If the user is already authenticated, redirect to dashboard.
 * - If the user is not authenticated, check if the intent is to verify via magic-link URL.
 */
export async function loader({ request }: Route.LoaderArgs) {
  // Check for existing session.
  const session = await getSession(request.headers.get('Cookie'))
  const user = session.get('user')

  // If the user is already authenticated, redirect to dashboard.
  if (user) return redirect('/dashboard')

  // Get token from the URL.
  const url = new URL(request.url)
  const token = url.searchParams.get('t')

  // Authenticate the user via magic-link URL.
  if (token) {
    try {
      return await authenticator.authenticate('TOTP', request)
    } catch (error) {
      if (error instanceof Response) return error
      return { authError: 'Could not verify the sign-in link.' }
    }
  }

  // Get TOTP cookie values.
  const cookie = new Cookie(request.headers.get('Cookie') || '')
  const totpCookieValue = cookie.get('_totp')

  if (totpCookieValue) {
    const params = new URLSearchParams(totpCookieValue)
    return {
      authError: params.get('error'),
    }
  }

  // If the TOTP cookie is not found, redirect to the login page.
  throw redirect('/auth/login')
}

/**
 * Action function that handles the TOTP verification form submission.
 * - Authenticates the user via TOTP (Form submission).
 */
export async function action({ request }: Route.ActionArgs) {
  try {
    // Authenticate the user via TOTP (Form submission).
    return await authenticator.authenticate('TOTP', request)
  } catch (error) {
    if (error instanceof Response) return error
    return { authError: 'Could not verify the sign-in code.' }
  }
}

export default function Verify() {
  const loaderData = useLoaderData<typeof loader>()
  const authError = 'authError' in loaderData ? loaderData.authError : null

  const fetcher = useFetcher()
  const isSubmitting = fetcher.state !== 'idle' || fetcher.formData != null

  // Either get the error from the fetcher (action) or the loader.
  const errors = fetcher.data?.authError || authError

  return (
    <div style={{ display: 'flex', flexDirection: 'column' }}>
      {/* Code Verification Form. */}
      <fetcher.Form method="POST">
        <input
          required
          name="code"
          autoComplete="one-time-code"
          placeholder="Enter the 6-character code"
        />
        <button type="submit" disabled={isSubmitting}>Continue</button>
      </fetcher.Form>

      {/* Request New Code. */}
      {/* The strategy uses the pending sign-in email when sending a fresh code. */}
      <fetcher.Form method="POST" action="/auth/login">
        <button type="submit">Request new Code</button>
      </fetcher.Form>
      <Link to="/auth/login">Start sign-in again</Link>

      {/* Errors Handling. */}
      {errors && <p>{errors}</p>}
    </div>
  )
}
```

### `logout.tsx`

This action clears the session and redirects to the login page after a POST.

```tsx
// app/routes/logout.tsx
import { sessionStorage } from '~/lib/auth-session.server'
import { redirect } from 'react-router'
import type { Route } from './+types/logout'

export async function action({ request }: Route.ActionArgs) {
  // Get the session.
  const session = await sessionStorage.getSession(request.headers.get('Cookie'))

  // Destroy the session and redirect to any route of your choice.
  return redirect('/auth/login', {
    headers: {
      'Set-Cookie': await sessionStorage.destroySession(session),
    },
  })
}
```

### `dashboard.tsx`

This route is used to display the authenticated user's dashboard (optional).

```tsx
// app/routes/dashboard.tsx
import { Form } from 'react-router'
import { getSession } from '~/lib/auth-session.server'
import { redirect } from 'react-router'
import { useLoaderData } from 'react-router'
import type { Route } from './+types/dashboard'

export async function loader({ request }: Route.LoaderArgs) {
  const session = await getSession(request.headers.get('Cookie'))
  const user = session.get('user')

  if (!user) return redirect('/auth/login')
  return { user }
}

export default function Account() {
  let { user } = useLoaderData<typeof loader>()

  return (
    <div style={{ display: 'flex', flexDirection: 'column' }}>
      <h1>{user && `Welcome ${user.email}`}</h1>

      {/* Log out */}
      <Form method="post" action="/auth/logout">
        <button type="submit">Log out</button>
      </Form>
    </div>
  )
}
```

## Configuration Options

See the [customization documentation](https://github.com/dev-xo/remix-auth-totp/blob/main/docs/customization.md) for the available TOTP strategy options.

## Support

If you found **Remix Auth TOTP** helpful, please consider supporting it with a ⭐ [Star](https://github.com/dev-xo/remix-auth-totp).
