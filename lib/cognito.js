'use strict';

const axios = require('axios');
const qs = require('qs');
const AmazonCognitoIdentity = require('amazon-cognito-identity-js');

function cognitoError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

async function cognitoRequest(operation, body) {
  const { UserPoolId, endpoint } = Cognito.poolData;
  const url = endpoint || `https://cognito-idp.${UserPoolId.split('_')[0]}.amazonaws.com/`;
  try {
    const { data } = await axios.post(url, body, {
      timeout: 5000,
      maxRedirects: 0,
      headers: {
        'Content-Type': 'application/x-amz-json-1.1',
        'X-Amz-Target': `AWSCognitoIdentityProviderService.${operation}`
      }
    });
    return data;
  } catch (err) {
    // Never propagate Axios errors or causes: they retain the entire request.
    if (err.code === 'ECONNABORTED' || err.code === 'ETIMEDOUT') {
      throw cognitoError('COGNITO_TIMEOUT', 'Cognito request timed out.');
    }
    const { data, headers } = err.response || {};
    const type = data?.__type || data?.code || headers?.['x-amzn-errortype'];
    const code = typeof type === 'string' && type.split('#').pop().split(':')[0];
    const fallback = 'Cognito request failed.';
    if (!code || !/^[A-Za-z][A-Za-z0-9]*Exception$/.test(code)) {
      throw cognitoError('COGNITO_REQUEST_FAILED', fallback);
    }
    // Validation messages can quote the rejected value.
    const message = data?.message || data?.Message;
    const sensitive = [
      body.AccessToken, body.Session, body.ChallengeResponses?.SOFTWARE_TOKEN_MFA_CODE,
      body.UserCode, body.PreviousPassword, body.ProposedPassword, data?.SecretCode
    ];
    const safe = typeof message === 'string' && !sensitive.some(value => value && message.includes(value));
    throw cognitoError(code, safe ? message : fallback);
  }
}

class Cognito {
  /**
   * @class
   * @classdesc - Class for authentication via AWS Cognito and ExpressJS
   */
  constructor() {}

  /**
   * Static method to get Implicit Grant URL
   * 
   * @returns {string} Implicit Grant URL string
   */
  static get implicitGrantUrl() { return `${Cognito.authDomain}/login?client_id=${Cognito.clientId}&scope=${Cognito.scope}&redirect_uri=${Cognito.callBackUrl}&response_type=token`; }
  
  /**
   * Static method to get Authorization Code Grant URL
   * 
   * @returns {string} Authorization Code Grant URL string
   */
  static get authCodeGrantUrl() { return `${Cognito.authDomain}/login?client_id=${Cognito.clientId}&scope=${Cognito.scope}&redirect_uri=${Cognito.callBackUrl}&response_type=code`; }

  /**
   * Static method to get the access token from server cookie
   * 
   * @param {object} req ExpressJS request object
   * @returns {string} accessToken string
   */
  static getAccessToken(req) { return req.cookies.AWSCognito_accessToken; }

  /**
   * For Implict Grant - Static method to extract the accessToken from the callback url
   * 
   * @param {string} callbackToken postback token return from Cognito (Implict Grant flow)
   * @returns {string|boolean} return false if error or accessToken string
   */
  static getAccessTokenCallback(callbackToken) {
    let match = callbackToken.match(/&access_token=(.*)&expires_in=3600&token_type=Bearer$/);
    if (!match) { return false; }
    else { return match[1]; }
  }

  /**
   * For Authorization Code Grant - Static method to obtain accessToken and/or refreshToken from authorization code
   * 
   * @param {string} authorizationCode authorization code returned from Cognito (Authorization Code Grant flow)
   * @returns {promise} promise with token object
   */
  static async getTokens(authorizationCode) {
    let response = await axios({
      method: "post",
      url: `${Cognito.authDomain}/oauth2/token`,
      data: qs.stringify({
        grant_type: "authorization_code",
        code: authorizationCode,
        client_id: Cognito.clientId,
        redirect_uri: Cognito.callBackUrl
      }),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });

    if (!response.data || !response.data.access_token || !response.data.refresh_token) {
      return Promise.reject("Missing access or refresh token!")
    }
    else {
      return Promise.resolve({
        accessToken: response.data.access_token,
        refreshToken: response.data.refresh_token
      });
    }
  }

  /**
   * Static method to get the accessToken / refreshToken via API
   * 
   * @param {string} username Username
   * @param {string} password Password
   * @param {boolean} [needRefreshToken=false] set true if refreshToken is needed, default is false
   * @returns {promise} promise with token or error object
   */
  static async getTokenByAPI(username, password, needRefreshToken = false) {
    const authenticationDetails = new AmazonCognitoIdentity.AuthenticationDetails({
      Username: username,
      Password: password
    });

    const cognitoUser = new AmazonCognitoIdentity.CognitoUser({
      Username: username,
      Pool: new AmazonCognitoIdentity.CognitoUserPool(Cognito.poolData)
    });

    return new Promise((resolve, reject) => {
      const unsupported = name => reject(cognitoError('UNSUPPORTED_CHALLENGE', `Unsupported challenge: ${name}`));
      cognitoUser.authenticateUser(authenticationDetails, {
        onSuccess: (result)=> {
          if (needRefreshToken) {
            resolve({
              accessToken: result.getAccessToken().getJwtToken(),
              refreshToken: result.getRefreshToken().getToken()
            });
          }
          else {
            resolve(result.getAccessToken().getJwtToken());
          }
        },
        onFailure: reject,
        totpRequired: () => {
          const error = cognitoError('MFA_REQUIRED', 'Authenticator code required.');
          const challenge = { username: cognitoUser.username, session: cognitoUser.Session };
          // Hidden-property inspection prints data properties, but does not invoke getters by default.
          Object.defineProperty(error, 'challenge', {
            enumerable: false,
            get: () => challenge
          });
          reject(error);
        },
        mfaRequired: () => unsupported('SMS_MFA'),
        selectMFAType: () => unsupported('SELECT_MFA_TYPE'),
        mfaSetup: () => unsupported('MFA_SETUP'),
        newPasswordRequired: () => unsupported('NEW_PASSWORD_REQUIRED'),
        customChallenge: () => unsupported('CUSTOM_CHALLENGE')
      });
    });
  }

  /** Complete a software-token challenge with the same return shapes as getTokenByAPI. */
  static async submitMfaCode({ username, session, code }, needRefreshToken = false) {
    const response = await cognitoRequest('RespondToAuthChallenge', {
      ClientId: Cognito.poolData.ClientId,
      ChallengeName: 'SOFTWARE_TOKEN_MFA',
      Session: session,
      ChallengeResponses: { USERNAME: username, SOFTWARE_TOKEN_MFA_CODE: code }
    });
    if (response?.ChallengeName) {
      throw cognitoError('UNSUPPORTED_CHALLENGE', 'An additional sign-in challenge is not supported.');
    }
    const { AccessToken: accessToken, RefreshToken: refreshToken } = response?.AuthenticationResult || {};
    if (typeof accessToken !== 'string' || !accessToken ||
        (needRefreshToken && (typeof refreshToken !== 'string' || !refreshToken))) {
      throw cognitoError('INVALID_RESPONSE', 'Missing sign-in tokens.');
    }
    return needRefreshToken ? { accessToken, refreshToken } : accessToken;
  }

  static async hasMfa(accessToken) {
    const user = await cognitoRequest('GetUser', { AccessToken: accessToken });
    const settings = user?.UserMFASettingList;
    return Array.isArray(settings) && settings.includes('SOFTWARE_TOKEN_MFA');
  }

  static async startMfaSetup(accessToken) {
    const result = await cognitoRequest('AssociateSoftwareToken', { AccessToken: accessToken });
    if (typeof result?.SecretCode !== 'string' || !result.SecretCode) {
      throw cognitoError('INVALID_RESPONSE', 'Missing authenticator setup secret.');
    }
    return result.SecretCode;
  }

  static async finishMfaSetup(accessToken, code) {
    const result = await cognitoRequest('VerifySoftwareToken', { AccessToken: accessToken, UserCode: code });
    if (result?.Status !== 'SUCCESS') {
      throw cognitoError('MFA_VERIFICATION_FAILED', 'Authenticator verification failed.');
    }
    await cognitoRequest('SetUserMFAPreference', {
      AccessToken: accessToken,
      SoftwareTokenMfaSettings: { Enabled: true, PreferredMfa: true }
    });
    return true;
  }

  static async changePasswordByToken(accessToken, oldPassword, newPassword) {
    await cognitoRequest('ChangePassword', {
      AccessToken: accessToken,
      PreviousPassword: oldPassword,
      ProposedPassword: newPassword
    });
    return true;
  }

  static async globalSignOutByToken(accessToken) {
    await cognitoRequest('GlobalSignOut', { AccessToken: accessToken });
    return true;
  }

  /**
   * Static method to set token to cookies
   * 
   * Using Lambda at AWS, only one cookie can be set in one http response
   * 
   * @param {object} res ExpressJS response object
   * @param {string} type "accessToken" or "refreshToken"
   * @param {string} token token string
   * @param {string} [contextPath=Cognito.defaultContextPath] context path string without trailing forward slash, default value: Cognito.defaultContextPath
   * @param {string} [domain=Cognito.defaultCookieDomain] domain string, default value: Cognito.defaultCookieDomain
   * @returns {boolean} true if success or false
   */
  static setCookie(res, type, token, contextPath = Cognito.defaultContextPath, domain = Cognito.defaultCookieDomain) {
    let now = new Date();
    if (type !== "accessToken" && type !== "refreshToken") { return false; }

    res.setHeader("Set-Cookie", type === "accessToken" ? 
      `AWSCognito_accessToken=${token}; Path=${contextPath}/; Domain=${domain}; Expires=${(new Date(now.getTime() + Cognito.accessTokenExp * 1000)).toUTCString()}; HttpOnly` :
      `AWSCognito_refreshToken=${token}; Path=${contextPath}/; Domain=${domain}; Expires=${(new Date(now.getTime() + Cognito.refreshTokenExp * 1000)).toUTCString()}; HttpOnly`
    );

    return true;
  }

  /**
   * Static method to check if having valid accessToken or refreshToken
   * 
   * @param {object} req ExpressJS request object
   * @param {object} res ExpressJS response object
   * @returns {promise} promise with accessToken string if success or false
   */
  static async checkToken(req, res) {
    if (req.cookies.AWSCognito_accessToken) { return Promise.resolve(req.cookies.AWSCognito_accessToken); }
    else if (req.cookies.AWSCognito_refreshToken) {
      let username = req.cookies.AWSCognito_username;
      if (!username) { return Promise.resolve(false); }

      let cognitoUser = new AmazonCognitoIdentity.CognitoUser({
        Username: username,
        Pool: new AmazonCognitoIdentity.CognitoUserPool(Cognito.poolData)
      });

      let token = new AmazonCognitoIdentity.CognitoRefreshToken({ RefreshToken: req.cookies.AWSCognito_refreshToken });
      let refreshSession = new Promise((resolve, reject)=> {
        cognitoUser.refreshSession(token, (err, session)=> {
        if (session) { resolve(session); }
        else if (err) { reject(err); }
      })});

      let error;
      refreshSession = await refreshSession.catch(err => error = err);
      if (error && error.message !== "Invalid Refresh Token" && error.message !== "Refresh Token has been revoked") { return Promise.reject(error); }
      else if (error && (error.message === "Invalid Refresh Token" || error.message === "Refresh Token has been revoked")) { return Promise.resolve(false); }

      let accessToken = refreshSession.accessToken.getJwtToken();
      Cognito.setCookie(res, "accessToken", accessToken, Cognito.defaultContextPath, Cognito.defaultCookieDomain);

      return Promise.resolve(accessToken);
    }
  }

  /**
   * Static method to locally sign out by clearing token cookie
   * 
   * Note: res.cookie() and res.clearCookie() do not work with serverless
   * 
   * @param {object} res ExpressJS response object
   * @param {string} type "accessToken" or "refreshToken"
   * @param {string} [contextPath=Cognito.defaultContextPath] context path string without trailing forward slash, default value: Cognito.defaultContextPath
   * @param {string} [domain=Cognito.defaultCookieDomain] domain string, default value: Cognito.defaultCookieDomain
   * @returns {boolean} true if success or false
   */
  static signOut(res, type, contextPath = Cognito.defaultContextPath, domain = Cognito.defaultCookieDomain) {
    if (type !== "accessToken" && type !== "refreshToken") { return false; }

    res.setHeader("Set-Cookie", type === "accessToken" ? 
      `AWSCognito_accessToken=; Path=${contextPath}/; Domain=${domain}; Expires=${(new Date()).toUTCString()};` :
      `AWSCognito_refreshToken=; Path=${contextPath}/; Domain=${domain}; Expires=${(new Date()).toUTCString()};`
    );
    return true;
  }

  /**
   * Static method to getSession by authenticated user
   * 
   * @param {object} cognitoUser Cognito User object
   * @returns {promise} promise with Cognito User object with session set
   */
  static async getSession(cognitoUser) {
    let error;

    await new Promise((resolve, reject)=> {
      cognitoUser.getSession((err)=> {
        if (err) { reject(err); }
        resolve();
      });
    }).catch(err => error = err);

    if (error) { return Promise.reject(error); }
    return Promise.resolve(cognitoUser);
  }

  /**
   * Static method to globally signOut for authenticated session - refreshToken is invalidated, accessToken will work until they are expired
   * 
   * Reference: {@link https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GlobalSignOut.html}
   * 
   * @param {string} username Username
   * @returns {promise} promise with boolean true if success or error object
   */
  static async globalSignOut(username) {
    let error, cognitoUser = new AmazonCognitoIdentity.CognitoUser({
      Username: username,
      Pool: new AmazonCognitoIdentity.CognitoUserPool(Cognito.poolData)
    });

    // Need to getSession in order to GlobalSignOut
    //
    await Cognito.getSession(cognitoUser);

    await new Promise((resolve, reject)=> {
      cognitoUser.globalSignOut({
        onSuccess: ()=> resolve(),
        onFailure: (err)=> reject(err)
      });
    }).catch(err => error = err);

    if (error) { return Promise.reject(error); }
    else { return Promise.resolve(true); }
  }

  /**
   * Static method to change password on authenticated session
   * 
   * @param {string} username Username
   * @param {string} oldPassword Current / Old password
   * @param {string} newPassword New password
   * @returns {promise} promise with boolean true if success or error object
   */
  static async changePassword(username, oldPassword, newPassword) {
    let error, cognitoUser = new AmazonCognitoIdentity.CognitoUser({
      Username: username,
      Pool: new AmazonCognitoIdentity.CognitoUserPool(Cognito.poolData)
    });

    // Need to getSession in order to changePassword
    //
    await Cognito.getSession(cognitoUser);

    await new Promise((resolve, reject)=> {
      cognitoUser.changePassword(oldPassword, newPassword, (err)=> {
        if (err) { reject(err); }
        resolve();
      });
    }).catch(err => error = err);

    if (error) { return Promise.reject(error); }
    else { return Promise.resolve(true); }
  }
  
  /**
   * Static method of forgot Password flow for unauthenticated session
   * - sendForgotPasswordCode - initiate the password reset, AWS Cognito will email the verification code to user
   * - confirmPassword - update password by using the verification code
   * 
   * @param {string} username Username
   * @returns {promise} promise with boolean true if success or error object
   */
  static async sendForgotPasswordCode(username) {
    let error, cognitoUser = new AmazonCognitoIdentity.CognitoUser({
      Username: username,
      Pool: new AmazonCognitoIdentity.CognitoUserPool(Cognito.poolData)
    });

    await new Promise((resolve, reject)=> {
      cognitoUser.forgotPassword({
        onSuccess: ()=> resolve(),
        onFailure: (err)=> reject(err)
      });
    }).catch(err => error = err);

    if (error) { return Promise.reject(error); }
    else { return Promise.resolve(true); }
  }

  /**
   * Static method to update password by using the verification code
   * 
   * @param {string} username Username
   * @param {string} newPassword New password
   * @param {string} verificationCode Verification code
   * @returns {promise} promise with boolean true if success or error object
   */
  static async confirmPassword(username, newPassword, verificationCode) {
    let error, cognitoUser = new AmazonCognitoIdentity.CognitoUser({
      Username: username,
      Pool: new AmazonCognitoIdentity.CognitoUserPool(Cognito.poolData)
    });

    await new Promise((resolve, reject)=> {
      cognitoUser.confirmPassword(verificationCode, newPassword, {
        onSuccess() { resolve(); },
        onFailure(err) { reject(err); }
      });
    }).catch(err => error = err);

    if (error) { return Promise.reject(error); }
    else { return Promise.resolve(true); }
  }
}

module.exports = Cognito;
