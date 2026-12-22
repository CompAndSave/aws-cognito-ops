'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomInt, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const http = require('node:http');
const { inspect, isDeepStrictEqual } = require('node:util');
const axios = require('axios');
const Cognito = require('..');

const pool = { UserPoolId: 'eu-west-1_offline', ClientId: 'offline' };
const accessToken = randomUUID();
const refreshToken = randomUUID();
const secret = randomUUID();
const oldPassword = randomUUID();
const newPassword = randomUUID();
const challenge = {
  username: 'canonical',
  session: randomUUID(),
  code: String(randomInt(100000)).padStart(6, '0')
};

// Never send a test request off-machine, even if the endpoint override regresses.
function configure(t, endpoint, adapter) {
  Cognito.poolData = { ...pool, endpoint };
  const id = axios.interceptors.request.use(config => {
    if (adapter) { config.adapter = adapter; }
    else if (config.url !== endpoint) { throw new Error('Unexpected destination'); }
    config.proxy = false;
    return config;
  });
  t.after(() => axios.interceptors.request.eject(id));
}

async function fakeCognito(t, ...replies) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) { body += chunk; }
    requests.push({ method: req.method, headers: req.headers, body: JSON.parse(body) });
    const reply = replies.shift();
    if (typeof reply === 'function') { return reply(res); }
    res.writeHead(200, { 'Content-Type': 'application/x-amz-json-1.1' });
    res.end(JSON.stringify(reply || {}));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  configure(t, `http://127.0.0.1:${server.address().port}/`);

  return (...expected) => {
    assert.equal(requests.length, expected.length);
    expected.forEach(([operation, body], i) => {
      const request = requests[i];
      assert.equal(request.method, 'POST');
      assert.equal(request.headers['x-amz-target'], 'AWSCognitoIdentityProviderService.' + operation);
      assert.equal(request.headers['content-type'], 'application/x-amz-json-1.1');
      // A deepEqual failure would print the whole request, including credentials.
      assert.ok(isDeepStrictEqual(request.body, body), operation + ' body mismatch');
    });
  };
}

test('default destination uses the user pool region without contacting AWS', async (t) => {
  let url;
  configure(t, undefined, async config => {
    url = config.url;
    return { data: {} };
  });
  await Cognito.hasMfa(accessToken);
  assert.equal(url, 'https://cognito-idp.eu-west-1.amazonaws.com/');
});

const respond = ['RespondToAuthChallenge', {
  ClientId: pool.ClientId,
  ChallengeName: 'SOFTWARE_TOKEN_MFA',
  Session: challenge.session,
  ChallengeResponses: { USERNAME: challenge.username, SOFTWARE_TOKEN_MFA_CODE: challenge.code }
}];

for (const remember of [false, true]) {
  test('submitMfaCode returns ' + (remember ? 'both tokens' : 'only the access token by default'), async (t) => {
    const check = await fakeCognito(t, {
      AuthenticationResult: { AccessToken: accessToken, RefreshToken: refreshToken, IdToken: randomUUID() }
    });
    const result = remember ? await Cognito.submitMfaCode(challenge, true) : await Cognito.submitMfaCode(challenge);
    assert.ok(isDeepStrictEqual(result, remember ? { accessToken, refreshToken } : accessToken));
    check(respond);
  });
}

const authorized = { AccessToken: accessToken };
const verify = ['VerifySoftwareToken', { ...authorized, UserCode: challenge.code }];
const preference = ['SetUserMFAPreference', {
  ...authorized, SoftwareTokenMfaSettings: { Enabled: true, PreferredMfa: true }
}];
const changePassword = ['ChangePassword', {
  ...authorized, PreviousPassword: oldPassword, ProposedPassword: newPassword
}];

test('hasMfa returns only a boolean for software MFA, not other user data', async (t) => {
  const check = await fakeCognito(t,
    { UserMFASettingList: ['SMS_MFA', 'SOFTWARE_TOKEN_MFA'], Username: 'canonical' },
    { UserMFASettingList: ['SMS_MFA'] }, {});
  assert.ok(await Cognito.hasMfa(accessToken) === true);
  assert.ok(await Cognito.hasMfa(accessToken) === false);
  assert.ok(await Cognito.hasMfa(accessToken) === false);
  check(['GetUser', authorized], ['GetUser', authorized], ['GetUser', authorized]);
});

test('startMfaSetup returns only the secret string', async (t) => {
  const check = await fakeCognito(t, { SecretCode: secret, Session: challenge.session });
  assert.ok(await Cognito.startMfaSetup(accessToken) === secret);
  check(['AssociateSoftwareToken', authorized]);
});

test('finishMfaSetup verifies before enabling and preferring software MFA', async (t) => {
  const check = await fakeCognito(t, { Status: 'SUCCESS' }, {});
  assert.ok(await Cognito.finishMfaSetup(accessToken, challenge.code) === true);
  check(verify, preference);
});

test('changePasswordByToken sends both passwords with the access token', async (t) => {
  const check = await fakeCognito(t, {});
  assert.ok(await Cognito.changePasswordByToken(accessToken, oldPassword, newPassword) === true);
  check(changePassword);
});

test('globalSignOutByToken sends only the access token', async (t) => {
  const check = await fakeCognito(t, {});
  assert.ok(await Cognito.globalSignOutByToken(accessToken) === true);
  check(['GlobalSignOut', authorized]);
});

function failure(data, headers = {}) {
  return res => {
    res.writeHead(400, { 'Content-Type': 'application/x-amz-json-1.1', ...headers });
    res.end(JSON.stringify(data));
  };
}

function rejectsSafely(promise, code, message) {
  return assert.rejects(promise, error => {
    assert.ok(Object.getPrototypeOf(error) === Error.prototype);
    assert.ok(Reflect.ownKeys(error).every(key => ['stack', 'message', 'code'].includes(key)));
    assert.ok(error.code === code, 'Unexpected error code');
    assert.ok(message ? error.message === message : !!error.message, 'Unexpected error message');
    const output = inspect(error, { showHidden: true }) + JSON.stringify(error);
    for (const value of [accessToken, refreshToken, oldPassword, newPassword, secret, challenge.session, challenge.code]) {
      assert.ok(!output.includes(value), 'Sensitive data in error');
    }
    return true;
  });
}

test('wrong code preserves the Cognito exception and message without the Axios request', async (t) => {
  const message = 'Incorrect verification code.';
  const check = await fakeCognito(t, failure({
    __type: 'com.amazonaws.cognitoidentityprovider#CodeMismatchException', message, SecretCode: secret
  }));
  await rejectsSafely(Cognito.submitMfaCode(challenge), 'CodeMismatchException', message);
  check(respond);
});

test('expired session preserves NotAuthorizedException and the service message', async (t) => {
  const message = 'Session expired.';
  const check = await fakeCognito(t, failure({ __type: 'NotAuthorizedException', Message: message }));
  await rejectsSafely(Cognito.submitMfaCode(challenge), 'NotAuthorizedException', message);
  check(respond);
});

test('submitMfaCode never resolves a follow-up challenge or incomplete token pair', async (t) => {
  const check = await fakeCognito(t,
    { ChallengeName: 'SMS_MFA', Session: challenge.session },
    { AuthenticationResult: { AccessToken: accessToken } });
  await rejectsSafely(Cognito.submitMfaCode(challenge), 'UNSUPPORTED_CHALLENGE');
  await rejectsSafely(Cognito.submitMfaCode(challenge, true), 'INVALID_RESPONSE');
  check(respond, respond);
});

test('setup rejects a missing secret', async (t) => {
  const check = await fakeCognito(t, { Session: challenge.session });
  await rejectsSafely(Cognito.startMfaSetup(accessToken), 'INVALID_RESPONSE');
  check(['AssociateSoftwareToken', authorized]);
});

test('unsuccessful or missing verification status never changes preferences', async (t) => {
  const check = await fakeCognito(t, { Status: 'ERROR' }, {});
  await rejectsSafely(Cognito.finishMfaSetup(accessToken, challenge.code), 'MFA_VERIFICATION_FAILED');
  await rejectsSafely(Cognito.finishMfaSetup(accessToken, challenge.code), 'MFA_VERIFICATION_FAILED');
  check(verify, verify);
});

test('a verification exception stops setup and suppresses echoed codes', async (t) => {
  const check = await fakeCognito(t, failure({ __type: 'CodeMismatchException', message: 'Invalid: ' + challenge.code }));
  await rejectsSafely(Cognito.finishMfaSetup(accessToken, challenge.code), 'CodeMismatchException');
  check(verify);
});

test('a preference failure after successful verification is not reported as success', async (t) => {
  const message = 'Invalid preference.';
  const check = await fakeCognito(t, { Status: 'SUCCESS' },
    failure({ message }, { 'x-amzn-errortype': 'InvalidParameterException:http' }));
  await rejectsSafely(Cognito.finishMfaSetup(accessToken, challenge.code), 'InvalidParameterException', message);
  check(verify, preference);
});

test('Cognito validation errors cannot echo passwords, tokens, codes or sessions', async (t) => {
  const check = await fakeCognito(t,
    failure({ __type: 'InvalidPasswordException', message: [oldPassword, newPassword, accessToken].join(' ') }),
    failure({ __type: 'InvalidParameterException', message: challenge.session + ' ' + challenge.code }));
  await rejectsSafely(Cognito.changePasswordByToken(accessToken, oldPassword, newPassword), 'InvalidPasswordException');
  await rejectsSafely(Cognito.submitMfaCode(challenge), 'InvalidParameterException');
  check(changePassword, respond);
});

test('connection failure rejects without request or response details', async (t) => {
  const check = await fakeCognito(t, res => res.destroy());
  await rejectsSafely(Cognito.changePasswordByToken(accessToken, oldPassword, newPassword), 'COGNITO_REQUEST_FAILED');
  check(changePassword);
});

test('redirects cannot forward credentials', async (t) => {
  const check = await fakeCognito(t, res => {
    res.writeHead(307, { Location: '/other' });
    res.end();
  });
  await rejectsSafely(Cognito.submitMfaCode(challenge), 'COGNITO_REQUEST_FAILED');
  check(respond);
});

test('a stalled request times out without leaking the request', { timeout: 10000 }, async (t) => {
  const check = await fakeCognito(t, () => {});
  await rejectsSafely(Cognito.submitMfaCode(challenge), 'COGNITO_TIMEOUT');
  check(respond);
});
