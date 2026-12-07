import { Cookie } from '@mjackson/headers'
import { compactDecrypt } from 'jose'
import { Authenticator } from 'remix-auth'
import { expect, test, vi } from 'vitest'
import { TOTPStrategy, type SendTOTPOptions } from '../src/index'
import { asJweKey, assertTOTPData, generateSecret } from '../src/utils'
import { DEFAULT_EMAIL, HOST_URL, SECRET_ENV } from './utils'

test.each(['code', 'magic link'])(
  'verifies the encrypted recipient via %s',
  async (method) => {
    const sendTOTP = vi.fn(async (_options: SendTOTPOptions) => {})
    const verify = vi.fn(async ({ email }: { email: string }) => ({ email }))
    const strategy = new TOTPStrategy(
      {
        secret: SECRET_ENV,
        sendTOTP,
        magicLinkUrl: method === 'code' ? false : `${HOST_URL}/verify`,
        emailSentRedirect: '/verify',
        successRedirect: '/account',
        failureRedirect: '/login',
      },
      verify,
    )
    const authenticator = new Authenticator({ strategies: { TOTP: strategy } })

    const issued = await authenticator
      .authenticate(
        'TOTP',
        new Request(`${HOST_URL}/login`, {
          method: 'POST',
          body: new URLSearchParams({ email: DEFAULT_EMAIL }),
        }),
      )
      .catch((error: unknown) => {
        if (error instanceof Response) return error
        throw error
      })
    expect(issued).toBeInstanceOf(Response)
    if (!(issued instanceof Response)) throw new Error('Expected the issuance redirect.')
    expect(issued.headers.get('Location')).toBe('/verify')

    const cookie = new Cookie(issued.headers.get('Set-Cookie') ?? '').get('_totp')
    const session = new URLSearchParams(cookie)
    const { jwe } = JSON.parse(session.get('totp') ?? '{}')
    const { plaintext } = await compactDecrypt(jwe, asJweKey(SECRET_ENV))
    const challenge: unknown = JSON.parse(new TextDecoder().decode(plaintext))
    assertTOTPData(challenge, DEFAULT_EMAIL)

    expect(sendTOTP).toHaveBeenCalledOnce()
    const [{ email, code, magicLink }] = sendTOTP.mock.calls[0]
    expect(challenge.email).toBe(email)
    const headers = { cookie: issued.headers.get('Set-Cookie') ?? '' }
    let request: Request
    if (method === 'code') {
      expect(magicLink).toBeUndefined()
      request = new Request(`${HOST_URL}/verify`, {
        method: 'POST',
        headers,
        body: new URLSearchParams({ code }),
      })
    } else {
      if (!magicLink) throw new Error('Expected a magic link.')
      const link = new URL(magicLink)
      const { plaintext: linkPlaintext } = await compactDecrypt(
        link.searchParams.get('t') ?? '',
        asJweKey(SECRET_ENV),
      )
      expect(JSON.parse(new TextDecoder().decode(linkPlaintext))).toMatchObject({
        challengeId: challenge.challengeId,
        code,
        origin: HOST_URL,
      })
      // The app server can receive an internal URL behind a reverse proxy.
      const internalUrl = new URL(link.pathname + link.search, 'http://localhost:3000')
      request = new Request(internalUrl, { headers })
    }

    const redirect = await authenticator
      .authenticate('TOTP', request)
      .catch((error: unknown) => {
        if (error instanceof Response) return error
        throw error
      })
    expect(redirect).toBeInstanceOf(Response)
    if (!(redirect instanceof Response)) throw new Error('Expected the success redirect.')
    expect(redirect.status).toBe(302)
    expect(redirect.headers.get('Location')).toBe('/account')
    expect(verify).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ email: DEFAULT_EMAIL }),
    )
  },
)

test('requires a matching recipient and challenge ID in the decrypted payload', () => {
  const oldPayload = { secret: 'example', createdAt: Date.now() }
  const challenge = {
    ...oldPayload,
    email: DEFAULT_EMAIL,
    challengeId: 'issued-challenge',
  }

  expect(() => assertTOTPData(oldPayload, DEFAULT_EMAIL)).toThrow('Invalid totp data.')
  expect(() => assertTOTPData(challenge, 'different@example.test')).toThrow(
    'Invalid totp data.',
  )
  expect(() => assertTOTPData({ ...challenge, challengeId: '' }, DEFAULT_EMAIL)).toThrow(
    'Invalid totp data.',
  )
})

test('derives distinct secrets for challenges that share a configured seed', async () => {
  const seed = 'MZXW6YTBOI======'
  const [first, second] = await Promise.all([generateSecret(seed), generateSecret(seed)])
  expect(first).toMatch(/^[A-Z2-7]{52}={4}$/)
  expect(second).toMatch(/^[A-Z2-7]{52}={4}$/)
  expect(first).not.toBe(second)
})
