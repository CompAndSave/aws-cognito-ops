'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { format, inspect, isDeepStrictEqual } = require('node:util');
const { CognitoUser } = require('amazon-cognito-identity-js');
const Cognito = require('..');

Cognito.poolData = { UserPoolId: 'us-west-2_offline', ClientId: 'offline' };

function signIn(t, authenticate, needRefreshToken) {
  t.mock.method(CognitoUser.prototype, 'authenticateUser', authenticate);
  return Cognito.getTokenByAPI('alias', randomUUID(), needRefreshToken);
}

test('ordinary SRP sign-in returns only the access token by default', async (t) => {
  const accessToken = randomUUID();
  const result = await signIn(t, function (details, callbacks) {
    assert.equal(this.getAuthenticationFlowType(), 'USER_SRP_AUTH');
    assert.equal(details.getUsername(), 'alias');
    callbacks.onSuccess({ getAccessToken: () => ({ getJwtToken: () => accessToken }) });
  });
  assert.ok(result === accessToken);
});

test('ordinary sign-in can still return both tokens', async (t) => {
  const accessToken = randomUUID();
  const refreshToken = randomUUID();
  const result = await signIn(t, (details, callbacks) => {
    callbacks.onSuccess({
      getAccessToken: () => ({ getJwtToken: () => accessToken }),
      getRefreshToken: () => ({ getToken: () => refreshToken })
    });
  }, true);
  assert.ok(isDeepStrictEqual(result, { accessToken, refreshToken }));
});

test('ordinary sign-in still rejects with the SDK failure', async (t) => {
  const failure = new Error('Authentication failed');
  await assert.rejects(signIn(t, (details, callbacks) => callbacks.onFailure(failure)),
    error => error === failure);
});

function challenge(t, name, session) {
  return signIn(t, function (details, callbacks) {
    // Skip SRP network traffic, but let the SDK set Session and dispatch the callback.
    this.username = 'canonical';
    this.authenticateUserInternal({ ChallengeName: name, Session: session }, {
      getNewPasswordRequiredChallengeUserAttributePrefix: () => 'userAttributes.'
    }, callbacks);
  });
}

test('TOTP rejects with a private challenge using the post-SRP username', async (t) => {
  const session = randomUUID();
  await assert.rejects(challenge(t, 'SOFTWARE_TOKEN_MFA', session), error => {
    assert.ok(error instanceof Error);
    assert.equal(error.code, 'MFA_REQUIRED');
    assert.ok(isDeepStrictEqual(error.challenge, { username: 'canonical', session }));
    const code = randomUUID();
    assert.ok(isDeepStrictEqual({ ...error.challenge, code }, { username: 'canonical', session, code }));
    assert.equal(Object.getOwnPropertyDescriptor(error, 'challenge').enumerable, false);
    for (const output of [inspect(error), JSON.stringify(error)]) {
      assert.ok(!output.includes(session) && !output.includes('canonical'));
    }
    return true;
  });
});

for (const [name, render] of [
  ['format %o', error => format('%o', error)],
  ['inspect with showHidden', error => inspect(error, { showHidden: true })]
]) {
  test('TOTP challenge stays private under ' + name, async (t) => {
    const session = randomUUID();
    await assert.rejects(challenge(t, 'SOFTWARE_TOKEN_MFA', session), error => {
      assert.equal(error.code, 'MFA_REQUIRED');
      const output = render(error);
      assert.ok(!output.includes(session) && !output.includes('canonical'));
      return true;
    });
  });
}

for (const name of ['SMS_MFA', 'SELECT_MFA_TYPE', 'MFA_SETUP', 'NEW_PASSWORD_REQUIRED', 'CUSTOM_CHALLENGE']) {
  test(name + ' rejects by name without exposing challenge data', async (t) => {
    const session = randomUUID();
    await assert.rejects(challenge(t, name, session), error => {
      assert.ok(error instanceof Error);
      assert.equal(error.code, 'UNSUPPORTED_CHALLENGE');
      assert.ok(error.message.includes(name));
      assert.ok(!('challenge' in error));
      assert.ok(!inspect(error, { showHidden: true }).includes(session));
      return true;
    });
  });
}
