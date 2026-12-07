## Options and Customization

The Strategy includes a few options that can be customized.

## Email Validation

The email validation will match by default against a basic RegEx email pattern.
Feel free to customize it by passing `validateEmail` method to the TOTPStrategy Instance.

_This can be used to verify that the provided email is not a disposable one._

Pass an async function that returns `true` for addresses your application accepts.

## TOTP Generation

Pass `totpGeneration` to `TOTPStrategy` to customize code generation. Starting with `4.0.1`, a configured `totpGeneration.secret` is used as a seed for a fresh secret on each challenge.

```ts
export interface TOTPGenerationOptions {
  /**
   * Optional Base32 seed used to derive a fresh secret for each challenge.
   *
   * Defaults to a random Base32 secret.
   * @default random
   */
  secret?: string

  /**
   * The algorithm used to generate the TOTP.
   * @default 'SHA-256'
   */
  algorithm?: string

  /**
   * The character set used to generate the TOTP.
   * @default 'abcdefghijklmnpqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ123456789'
   */
  charSet?: string

  /**
   * The number of characters in the code.
   * @default 6
   */
  digits?: number

  /**
   * The number of seconds the TOTP will be valid.
   * @default 60
   */
  period?: number

  /**
   * The number of invalid magic-link tokens allowed by the cookie counter.
   * Apply server-side rate limiting to login and verification routes.
   * @default 3
   */
  maxAttempts?: number
}

const totpGeneration: TOTPGenerationOptions = { digits: 6, period: 60 }
```

## Custom Error Messages

The Strategy includes a few default error messages that can be customized by passing an object called `customErrors` to the TOTPStrategy Instance.

```ts
export interface CustomErrorsOptions {
  /**
   * The required email error message.
   */
  requiredEmail?: string

  /**
   * The invalid email error message.
   */
  invalidEmail?: string

  /**
   * The invalid TOTP error message.
   */
  invalidTotp?: string

  /**
   * The rate limit exceeded error message.
   */
  rateLimitExceeded?: string

  /**
   * The expired TOTP error message.
   */
  expiredTotp?: string

  /**
   * The missing session email error message.
   */
  missingSessionEmail?: string

  /**
   * The missing session totp error message.
   */
  missingSessionTotp?: string
}

const customErrors: CustomErrorsOptions = {
  requiredEmail: 'Whoops, email is required.',
}
```

## Strategy Options

Set `magicLinkUrl` from trusted app configuration. Use the `magicLink` value supplied to `sendTOTP` when including a link in your email. If you serve sign-in on several domains, use a strategy with its own configured URL for each trusted domain and route requests only to the matching strategy.

```ts
export interface TOTPStrategyOptions {
  /**
   * The secret used to encrypt the TOTP data.
   * Must be string of 64 hexadecimal characters.
   */
  secret: string

  /**
   * The optional cookie options.
   * @default undefined
   */
  cookieOptions?: Omit<SetCookieInit, 'name' | 'value'>

  /**
   * The TOTP generation configuration.
   */
  totpGeneration?: TOTPGenerationOptions

  /**
   * The trusted public HTTPS verification URL, or false for code-only sign-in.
   * Use a URL without credentials, a query string, or a fragment.
   * Loopback HTTP URLs are supported for local development.
   */
  magicLinkUrl: string | false

  /**
   * The custom errors configuration.
   */
  customErrors?: CustomErrorsOptions

  /**
   * The form input name used to get the email address.
   * @default "email"
   */
  emailFieldKey?: string

  /**
   * The form input name used to get the TOTP.
   * @default "code"
   */
  codeFieldKey?: string

  /**
   * The send TOTP method.
   */
  sendTOTP: SendTOTP

  /**
   * The validate email method.
   */
  validateEmail?: ValidateEmail

  /**
   * The redirect URL thrown after sending email.
   */
  emailSentRedirect: string

  /**
   * The redirect URL thrown after verification success.
   */
  successRedirect: string

  /**
   * The redirect URL thrown after verification failure.
   */
  failureRedirect: string
}
```

## Contributing

If you have any suggestion you'd like to share, feel free to open a PR!
