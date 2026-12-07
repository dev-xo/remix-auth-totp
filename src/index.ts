import { Strategy } from 'remix-auth/strategy'
import { generateTOTP, verifyTOTP } from '@epic-web/totp'
import { Cookie, SetCookie, type SetCookieInit } from '@mjackson/headers'
import * as jose from 'jose'
import { redirect } from './utils.js'
import {
  generateSecret,
  coerceToOptionalString,
  coerceToOptionalTotpSessionData,
  coerceToOptionalNonEmptyString,
  assertTOTPData,
  asJweKey,
  type TOTPChallengeData,
} from './utils.js'
import { STRATEGY_NAME, FORM_FIELDS, ERRORS } from './constants.js'

/**
 * The TOTP JWE data containing the secret.
 */
export interface TOTPData {
  /**
   * The TOTP secret.
   */
  secret: string

  /**
   * The time the TOTP was generated.
   */
  createdAt: number
}

/**
 * The TOTP data stored in the cookie.
 */
export interface TOTPCookieData {
  /**
   * The TOTP JWE of TOTPData.
   */
  jwe: string

  /**
   * The number of attempts the user tried to verify the TOTP.
   * @default 0
   */
  attempts: number
}

/**
 * The TOTP generation configuration.
 */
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
   * The number of digits used to generate the TOTP.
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

/**
 * The send TOTP configuration.
 */
export interface SendTOTPOptions {
  /**
   * The email address provided by the user.
   */
  email: string

  /**
   * The decrypted TOTP code.
   */
  code: string

  /**
   * The sign-in link, when magic links are enabled.
   */
  magicLink?: string

  /**
   * The request to generate the TOTP.
   */
  request: Request

  /**
   * The form data of the request.
   */
  formData: FormData
}

/**
 * The sender email method.
 * @param options The SendTOTPOptions options.
 */
export interface SendTOTP {
  (options: SendTOTPOptions): Promise<void>
}

/**
 * The validate email method.
 * Useful to ensure it's not a disposable email address.
 *
 * @param email The email address to validate.
 */
export interface ValidateEmail {
  (email: string): Promise<boolean>
}

/**
 * The custom errors configuration.
 */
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

/**
 * The TOTP Strategy options.
 */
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

/**
 * The verify method callback.
 * Returns the email user to be stored in the session.
 */
export interface TOTPVerifyParams {
  /**
   * The recipient authenticated by the encrypted TOTP challenge.
   */
  email: string

  /**
   * The formData object from the Request.
   */
  formData?: FormData

  /**
   * The Request object.
   */
  request: Request
}

/**
 * The magic link parameters.
 */
interface MagicLinkParams {
  /**
   * The TOTP code.
   */
  code: string

  /**
   * The TOTP expiry date.
   */
  expires: number

  /** The challenge that issued this magic link. */
  challengeId: string

  /** The configured public origin used when issuing the link. */
  origin: string
}

const TOTP_JWE_HEADER = { alg: 'dir', enc: 'A256GCM' }
const TOTP_JWE_OPTIONS = {
  keyManagementAlgorithms: [TOTP_JWE_HEADER.alg],
  contentEncryptionAlgorithms: [TOTP_JWE_HEADER.enc],
}

function parseMagicLinkUrl(value: string): URL {
  if (typeof value !== 'string' || !URL.canParse(value)) {
    throw new Error(ERRORS.INVALID_MAGIC_LINK_URL)
  }

  const url = new URL(value)
  const localHttp =
    url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (
    (url.protocol !== 'https:' && !localHttp) ||
    url.hostname.includes('*') ||
    url.username ||
    url.password ||
    /[?#]/.test(value)
  ) {
    throw new Error(ERRORS.INVALID_MAGIC_LINK_URL)
  }

  return url
}

/**
 * A store class that manages TOTP-related state in a cookie.
 * Handles email, TOTP session data, and error messages.
 */
class TOTPStore {
  private email?: string
  private totp?: TOTPCookieData
  private error?: { message: string }

  /** The name of the cookie used to store TOTP data. */
  static COOKIE_NAME = '_totp'

  /**
   * Creates a new TOTPStore instance.
   * @param cookie - The Cookie instance used to manage cookie data.
   */
  constructor(private cookie: Cookie) {
    const raw = this.cookie.get(TOTPStore.COOKIE_NAME)
    if (raw) {
      const params = new URLSearchParams(raw)
      this.email = params.get('email') || undefined

      const totpRaw = params.get('totp')
      if (totpRaw) {
        try {
          this.totp = JSON.parse(totpRaw)
        } catch {
          // Silently handle invalid JSON in the TOTP data.
        }
      }

      const err = params.get('error')
      if (err) {
        this.error = { message: err }
      }
    }
  }

  /**
   * Creates a TOTPStore instance from a Request object.
   * @param request - The incoming request object.
   * @returns A new TOTPStore instance.
   */
  static fromRequest(request: Request): TOTPStore {
    return new TOTPStore(new Cookie(request.headers.get('cookie') ?? ''))
  }

  /**
   * Gets the stored email address.
   * @returns The email address or undefined if not set.
   */
  getEmail(): string | undefined {
    return this.email
  }

  /**
   * Gets the stored TOTP session data.
   * @returns The TOTP session data or undefined if not set.
   */
  getTOTP(): TOTPCookieData | undefined {
    return this.totp
  }

  /**
   * Gets the stored error message.
   * @returns The error object or undefined if no error exists.
   */
  getError(): { message: string } | undefined {
    return this.error
  }

  /**
   * Sets the email address in the store.
   * @param email - The email address to store or undefined to clear it.
   */
  setEmail(email: string | undefined): void {
    this.email = email
  }

  /**
   * Sets the TOTP session data in the store.
   * @param totp - The TOTP session data to store or undefined to clear it.
   */
  setTOTP(totp: TOTPCookieData | undefined): void {
    this.totp = totp
  }

  /**
   * Sets an error message in the store.
   * @param message - The error message to store or undefined to clear it.
   */
  setError(message: string | undefined): void {
    if (message) {
      this.error = { message }
    } else {
      this.error = undefined
    }
  }

  /**
   * Commits the current store state to a cookie string.
   *
   * @param options - Optional SetCookie configuration options.
   * @returns A string representation of the cookie with its current values.
   */
  commit(options: Omit<SetCookieInit, 'name' | 'value'> = {}): string {
    const params = new URLSearchParams()

    if (this.email) {
      params.set('email', this.email)
    }

    if (this.totp) {
      params.set('totp', JSON.stringify(this.totp))
    }

    if (this.error) {
      params.set('error', this.error.message)
    }

    const setCookie = new SetCookie({
      name: TOTPStore.COOKIE_NAME,
      value: params.toString(),
      httpOnly: true,
      path: '/',
      sameSite: 'Lax',
      maxAge: options.maxAge || 60 * 5, // 5 minutes in seconds.
      // `secure` may be passed in options, depending on environment.
      ...options,
    })

    return setCookie.toString()
  }
}

/**
 * The TOTP Strategy.
 */
export class TOTPStrategy<User> extends Strategy<User, TOTPVerifyParams> {
  public name = STRATEGY_NAME

  private readonly secret: string
  private readonly cookieOptions: Omit<SetCookieInit, 'name' | 'value'> | undefined
  private readonly totpGeneration: Pick<TOTPGenerationOptions, 'secret'> &
    Required<Omit<TOTPGenerationOptions, 'secret'>>
  private readonly magicLinkUrl: URL | undefined
  private readonly customErrors: Required<CustomErrorsOptions>
  private readonly emailFieldKey: string
  private readonly codeFieldKey: string
  private readonly sendTOTP: SendTOTP
  private readonly validateEmail: ValidateEmail
  private _emailSentRedirect: string
  private _successRedirect: string
  private _failureRedirect: string
  private readonly _totpGenerationDefaults = {
    algorithm: 'SHA-256',
    charSet: 'abcdefghijklmnpqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ123456789', // Does not include O or 0.
    digits: 6,
    period: 60,
    maxAttempts: 3,
  }
  private readonly _customErrorsDefaults: Required<CustomErrorsOptions> = {
    requiredEmail: ERRORS.REQUIRED_EMAIL,
    invalidEmail: ERRORS.INVALID_EMAIL,
    invalidTotp: ERRORS.INVALID_TOTP,
    expiredTotp: ERRORS.EXPIRED_TOTP,
    rateLimitExceeded: ERRORS.RATE_LIMIT_EXCEEDED,
    missingSessionEmail: ERRORS.MISSING_SESSION_EMAIL,
    missingSessionTotp: ERRORS.MISSING_SESSION_TOTP,
  }

  constructor(
    options: TOTPStrategyOptions,
    protected verify: (params: TOTPVerifyParams) => Promise<User>,
  ) {
    super(verify)
    this.secret = options.secret
    this.cookieOptions = options.cookieOptions || {}
    this.magicLinkUrl =
      options.magicLinkUrl === false ? undefined : parseMagicLinkUrl(options.magicLinkUrl)
    this.emailFieldKey = options.emailFieldKey ?? FORM_FIELDS.EMAIL
    this.codeFieldKey = options.codeFieldKey ?? FORM_FIELDS.CODE
    this.sendTOTP = options.sendTOTP
    this.validateEmail = options.validateEmail ?? this._validateEmailDefault
    this._emailSentRedirect = options.emailSentRedirect
    this._successRedirect = options.successRedirect
    this._failureRedirect = options.failureRedirect
    this.totpGeneration = {
      ...this._totpGenerationDefaults,
      ...options.totpGeneration,
    }
    this.customErrors = {
      ...this._customErrorsDefaults,
      ...options.customErrors,
    }
  }

  /** Gets the email sent redirect URL. */
  get emailSentRedirect(): string {
    return this._emailSentRedirect
  }

  /** Sets the email sent redirect URL. */
  set emailSentRedirect(url: string) {
    if (!url) {
      throw new Error(ERRORS.REQUIRED_EMAIL_SENT_REDIRECT_URL)
    }
    this._emailSentRedirect = url
  }

  /** Gets the success redirect URL. */
  get successRedirect(): string {
    return this._successRedirect
  }

  /** Sets the success redirect URL. */
  set successRedirect(url: string) {
    if (!url) {
      throw new Error(ERRORS.REQUIRED_SUCCESS_REDIRECT_URL)
    }
    this._successRedirect = url
  }

  /** Gets the failure redirect URL. */
  get failureRedirect(): string {
    return this._failureRedirect
  }

  /** Sets the failure redirect URL. */
  set failureRedirect(url: string) {
    if (!url) {
      throw new Error(ERRORS.REQUIRED_FAILURE_REDIRECT_URL)
    }
    this._failureRedirect = url
  }

  /**
   * Authenticates a user using TOTP.
   * If the user is already authenticated, simply returns the user.
   *
   * | Method | Email | Code | Sess. Email | Sess. TOTP | Action/Logic                             |
   * |--------|-------|------|-------------|------------|------------------------------------------|
   * | POST   | ✓     | -    | -           | -          | Generate/Send TOTP using form email.     |
   * | POST   | ✗     | ✗    | ✓           | -          | Generate/Send TOTP using session email.  |
   * | POST   | ✗     | ✓    | ✓           | ✓          | Validate form TOTP code.                 |
   * | GET    | -     | -    | ✓           | ✓          | Validate magic-link TOTP.                |
   *
   * @param {Request} request - The request object.
   * @returns {Promise<User>} The authenticated user.
   */
  async authenticate(request: Request): Promise<User> {
    if (!this.secret) throw new Error(ERRORS.REQUIRED_ENV_SECRET)
    if (!this._emailSentRedirect) throw new Error(ERRORS.REQUIRED_EMAIL_SENT_REDIRECT_URL)
    if (!this._successRedirect) throw new Error(ERRORS.REQUIRED_SUCCESS_REDIRECT_URL)
    if (!this._failureRedirect) throw new Error(ERRORS.REQUIRED_FAILURE_REDIRECT_URL)

    // Retrieve the TOTP store from request.
    const store = TOTPStore.fromRequest(request)

    const formData = await this._readFormData(request)
    const formDataEmail = coerceToOptionalNonEmptyString(formData.get(this.emailFieldKey))
    const formDataCode = coerceToOptionalNonEmptyString(formData.get(this.codeFieldKey))
    const sessionEmail = coerceToOptionalString(store.getEmail())
    const sessionTotp = coerceToOptionalTotpSessionData(store.getTOTP())

    let email = null

    if (request.method === 'POST') {
      if (formDataEmail) {
        email = formDataEmail
      } else if (sessionEmail && !formDataCode) {
        email = sessionEmail
      }
    }

    try {
      if (email) {
        // Generate the TOTP.
        const { code, jwe, magicLink } = await this._generateTOTP(email)

        // Send the TOTP to the user.
        await this.sendTOTP({
          email,
          code,
          magicLink,
          formData,
          request,
        })

        // Set the TOTP data in the store.
        const totpData: TOTPCookieData = { jwe, attempts: 0 }
        store.setEmail(email)
        store.setTOTP(totpData)
        store.setError(undefined)

        // Redirect to the email sent URL.
        throw redirect(this._emailSentRedirect, {
          headers: {
            'Set-Cookie': store.commit(this.cookieOptions),
          },
        })
      }

      // Try to get the TOTP code either from the form data or the magic link.
      const magicLink = await this._readMagicLink(request, sessionTotp)
      const code = formDataCode ?? magicLink?.code

      if (code) {
        if (!sessionEmail) throw new Error(this.customErrors.missingSessionEmail)
        if (!sessionTotp) throw new Error(this.customErrors.missingSessionTotp)

        const verifiedEmail = await this._validateTOTP({
          code,
          sessionEmail,
          sessionTotp,
          magicLink,
        })

        // Clear TOTP data since user verified successfully.
        store.setEmail(undefined)
        store.setTOTP(undefined)
        store.setError(undefined)

        // Call the verify method, allowing developers to handle the user.
        await this.verify({ email: verifiedEmail, formData, request })

        // Redirect to the success URL.
        throw redirect(this._successRedirect, {
          headers: {
            'Set-Cookie': store.commit(this.cookieOptions),
          },
        })
      }

      // If no email was provided, throw an error.
      throw new Error(this.customErrors.requiredEmail)
    } catch (err: unknown) {
      if (err instanceof Response) {
        const headers = new Headers(err.headers)
        headers.append('Set-Cookie', store.commit(this.cookieOptions))
        throw new Response(err.body, {
          status: err.status,
          headers: headers,
          statusText: err.statusText,
        })
      }
      if (err instanceof Error) {
        if (
          err.message === this.customErrors.rateLimitExceeded ||
          err.message === this.customErrors.expiredTotp
        ) {
          store.setTOTP(undefined)
        }
        store.setError(err.message)
        throw redirect(this._failureRedirect, {
          headers: {
            'Set-Cookie': store.commit(this.cookieOptions),
          },
        })
      }
      throw err
    }
  }

  /**
   * Reads the form data from the request.
   * @param request - The request object.
   * @returns The form data.
   */
  private async _readFormData(request: Request) {
    if (request.method !== 'POST') {
      return new FormData()
    }
    return await request.formData()
  }

  /**
   * Validates the TOTP and returns the recipient from the encrypted challenge.
   */
  private async _validateTOTP({
    code,
    sessionEmail,
    sessionTotp,
    magicLink,
  }: {
    code: string
    sessionEmail: string
    sessionTotp: TOTPCookieData
    magicLink?: MagicLinkParams
  }) {
    if (magicLink && Date.now() > magicLink.expires) {
      throw new Error(this.customErrors.expiredTotp)
    }

    let totpData: TOTPChallengeData
    try {
      const { plaintext } = await jose.compactDecrypt(
        sessionTotp.jwe,
        asJweKey(this.secret),
        TOTP_JWE_OPTIONS,
      )
      const payload: unknown = JSON.parse(new TextDecoder().decode(plaintext))
      assertTOTPData(payload, sessionEmail)
      totpData = payload
    } catch {
      throw new Error(this.customErrors.invalidTotp)
    }

    if (magicLink && magicLink.challengeId !== totpData.challengeId) {
      throw new Error(this.customErrors.invalidTotp)
    }

    if (Date.now() - totpData.createdAt > this.totpGeneration.period * 1000) {
      throw new Error(this.customErrors.expiredTotp)
    }

    const isValid = await verifyTOTP({
      ...this.totpGeneration,
      secret: totpData.secret,
      otp: code,
    })
    if (!isValid) {
      throw new Error(this.customErrors.invalidTotp)
    }

    return totpData.email
  }

  /**
   * Generates the TOTP.
   * @param email - The email address.
   * @returns The TOTP data.
   */
  private async _generateTOTP(email: string) {
    const isValidEmail = await this.validateEmail(email)
    if (!isValidEmail) throw new Error(this.customErrors.invalidEmail)

    const { otp: code, secret } = await generateTOTP({
      ...this.totpGeneration,
      secret: await generateSecret(this.totpGeneration.secret),
    })
    const challengeId = crypto.randomUUID()
    const totpData: TOTPChallengeData = { secret, createdAt: Date.now(), email, challengeId }

    const jwe = await new jose.CompactEncrypt(
      new TextEncoder().encode(JSON.stringify(totpData)),
    )
      .setProtectedHeader(TOTP_JWE_HEADER)
      .encrypt(asJweKey(this.secret))

    const magicLink = await this._generateMagicLink(code, challengeId)

    return {
      code,
      jwe,
      magicLink,
    }
  }

  /**
   * Encrypts magic link parameters.
   * @param params - The parameters to encrypt.
   * @returns The encrypted JWE token.
   */
  private async _encryptUrlParams(params: MagicLinkParams): Promise<string> {
    const payload = new TextEncoder().encode(JSON.stringify(params))
    return await new jose.CompactEncrypt(payload)
      .setProtectedHeader(TOTP_JWE_HEADER)
      .encrypt(asJweKey(this.secret))
  }

  /**
   * Decrypts and validates magic link parameters.
   * @param encrypted - The encrypted JWE token.
   * @param expectedOrigin - The configured public origin.
   * @returns The decrypted and validated parameters.
   */
  private async _decryptUrlParams(
    encrypted: string,
    expectedOrigin: string,
    sessionTotp?: TOTPCookieData,
  ): Promise<MagicLinkParams> {
    try {
      const { plaintext } = await jose.compactDecrypt(
        encrypted,
        asJweKey(this.secret),
        TOTP_JWE_OPTIONS,
      )
      const params = JSON.parse(new TextDecoder().decode(plaintext))

      if (
        typeof params?.code !== 'string' ||
        !params.code ||
        !Number.isFinite(params.expires) ||
        typeof params.challengeId !== 'string' ||
        !params.challengeId ||
        params.origin !== expectedOrigin
      ) {
        throw new Error('Invalid magic-link format.')
      }

      return params
    } catch {
      if (!sessionTotp || sessionTotp.attempts < this.totpGeneration.maxAttempts) {
        if (sessionTotp) {
          sessionTotp.attempts += 1
        }
        throw new Error(this.customErrors.invalidTotp)
      }

      throw new Error(this.customErrors.rateLimitExceeded)
    }
  }

  /**
   * Generates the magic link.
   * @param code - The TOTP code.
   * @param challengeId - The challenge that issued the magic link.
   * @returns The magic link.
   */
  private async _generateMagicLink(code: string, challengeId: string): Promise<string | undefined> {
    if (!this.magicLinkUrl) return

    const url = new URL(this.magicLinkUrl.href)

    const params: MagicLinkParams = {
      code,
      expires: Date.now() + this.totpGeneration.period * 1000,
      challengeId,
      origin: url.origin,
    }

    const encrypted = await this._encryptUrlParams(params)
    url.searchParams.set('t', encrypted)

    return url.toString()
  }

  /**
   * Reads the encrypted magic link from the request.
   * @param request - The request object.
   * @returns The authenticated magic link parameters.
   */
  private async _readMagicLink(
    request: Request,
    sessionTotp?: TOTPCookieData,
  ): Promise<MagicLinkParams | undefined> {
    if (request.method !== 'GET' || !this.magicLinkUrl) return

    const url = new URL(request.url)
    if (url.pathname !== this.magicLinkUrl.pathname) {
      throw new Error(ERRORS.INVALID_MAGIC_LINK_PATH)
    }

    const token = url.searchParams.get('t')
    if (token) return this._decryptUrlParams(token, this.magicLinkUrl.origin, sessionTotp)
  }

  /**
   * Validates the email format.
   * @param email - The email address.
   * @returns Whether the email is valid.
   */
  private async _validateEmailDefault(email: string) {
    const regexEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/gm
    return regexEmail.test(email)
  }
}
