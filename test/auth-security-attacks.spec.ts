import * as request from 'supertest';
import * as crypto from 'crypto';

const BASE_URL =
  process.env.TEST_API_URL || 'https://api.thebyteprism.com/api/v1';

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error(
    'JWT_SECRET environment variable is required for this security test.',
  );
}

describe('Authentication Security Attacks', () => {
  jest.setTimeout(30000);

  let accessToken: string;
  let refreshToken: string;
  let organizationId: string;

  const testUser = {
    phone: `03${Date.now().toString().slice(-9)}`,
    password: 'TestPassword123!',
    fullName: 'Security Test Owner',
    organizationName: `Security Test Org ${Date.now()}`,
  };

  beforeAll(async () => {
    const response = await request(BASE_URL)
      .post('/auth/register/owner')
      .send(testUser);

    expect(response.status).toBe(201);

    const data = response.body.data || response.body;

    accessToken = data.accessToken;
    refreshToken = data.refreshToken;
    organizationId = data.organization.id;

    expect(accessToken).toBeDefined();
    expect(refreshToken).toBeDefined();
    expect(organizationId).toBeDefined();
  });

  describe('JWT attacks', () => {
    it('accepts a valid access token', async () => {
      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(200);
      const data = response.body.data || response.body;
      expect(data.accessToken).toBeDefined();
    });

    it('rejects a token signed with the wrong secret', async () => {
      const forgedToken = createJwt(
        {
          sub: crypto.randomUUID(),
          phone: '03000000000',
          orgId: organizationId,
          membershipId: crypto.randomUUID(),
          role: 'owner',
        },
        'WRONG_SECRET',
      );

      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${forgedToken}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects a modified JWT payload without resigning', async () => {
      const modifiedToken = tamperWithPayload(accessToken, {
        role: 'owner',
        orgId: crypto.randomUUID(),
      });

      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${modifiedToken}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects alg:none tokens', async () => {
      const header = base64Url(
        JSON.stringify({
          alg: 'none',
          typ: 'JWT',
        }),
      );

      const payload = base64Url(
        JSON.stringify({
          sub: crypto.randomUUID(),
          phone: '03000000000',
          orgId: organizationId,
          membershipId: crypto.randomUUID(),
          role: 'owner',
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 900,
        }),
      );

      const noneToken = `${header}.${payload}.`;

      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${noneToken}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects an expired token', async () => {
      const expiredToken = createJwt(
        {
          sub: crypto.randomUUID(),
          phone: '03000000000',
          orgId: organizationId,
          membershipId: crypto.randomUUID(),
          role: 'owner',
        },
        JWT_SECRET,
        -60,
      );

      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${expiredToken}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects a JWT missing sub', async () => {
      const token = createJwt(
        {
          phone: '03000000000',
          orgId: organizationId,
          membershipId: crypto.randomUUID(),
          role: 'owner',
        },
        JWT_SECRET,
      );

      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${token}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects a JWT missing orgId', async () => {
      const token = createJwt(
        {
          sub: crypto.randomUUID(),
          phone: '03000000000',
          membershipId: crypto.randomUUID(),
          role: 'owner',
        },
        JWT_SECRET,
      );

      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${token}`)
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects a missing Authorization header', async () => {
      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects an empty Authorization header', async () => {
      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', '')
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });

    it('rejects a malformed Authorization header', async () => {
      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', 'Bearer definitely-not-a-jwt')
        .send({
          organizationId,
        });

      expect(response.status).toBe(401);
    });
  });

  describe('Phase 2 — Refresh Token Attacks', () => {
    it('normal refresh: valid refresh token rotates and returns new access + refresh tokens', async () => {
      const response = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken });

      expect(response.status).toBe(200);

      const data = response.body.data || response.body;
      expect(data.accessToken).toBeDefined();
      expect(data.refreshToken).toBeDefined();
      expect(typeof data.refreshToken).toBe('string');
      expect(data.refreshToken).not.toBe(refreshToken);

      // Save new tokens for subsequent tests
      accessToken = data.accessToken;
      refreshToken = data.refreshToken;
    });

    it('old-token replay: reuse of the original refresh token is rejected with 401', async () => {
      // Replaying the first original refresh token that was just rotated
      const originalToken = testUser.phone; // We can re-test using the original registration token
      // Specifically, we use the token before rotation:
      // Note: in the previous test, 'refreshToken' was updated to the new token.
      // Let's create a fresh user specifically for old-token replay to ensure test independence:
      const isolatedUser = {
        phone: `03${Date.now().toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Replay Test Owner',
        organizationName: `Replay Test Org ${Date.now()}`,
      };

      const reg = await request(BASE_URL)
        .post('/auth/register/owner')
        .send(isolatedUser);
      expect(reg.status).toBe(201);
      const regData = reg.body.data || reg.body;
      const initialRefreshToken = regData.refreshToken;

      // 1. Rotate once -> Should succeed
      const firstRefresh = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: initialRefreshToken });
      expect(firstRefresh.status).toBe(200);
      const rotatedData = firstRefresh.body.data || firstRefresh.body;
      expect(rotatedData.refreshToken).not.toBe(initialRefreshToken);

      // 2. Replay initialRefreshToken -> Should be rejected with 401
      const replay = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: initialRefreshToken });

      expect(replay.status).toBe(401);
    });

    it(
      'concurrent 10-request race: exactly 1 request succeeds (200) and 9 fail (401)',
      async () => {
        // Create a dedicated user to isolate this race condition test
        const raceUser = {
          phone: `03${Date.now().toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'Race Test Owner',
          organizationName: `Race Test Org ${Date.now()}`,
        };

        const reg = await request(BASE_URL)
          .post('/auth/register/owner')
          .send(raceUser);
        expect(reg.status).toBe(201);
        const regData = reg.body.data || reg.body;
        const raceRefreshToken = regData.refreshToken;

        // Fire 10 simultaneous refresh requests with the exact same refresh token
        const promises = Array.from({ length: 10 }).map(() =>
          request(BASE_URL)
            .post('/auth/refresh')
            .send({ refreshToken: raceRefreshToken }),
        );

        const responses = await Promise.all(promises);

        const successfulResponses = responses.filter((r) => r.status === 200);
        const failedResponses = responses.filter((r) => r.status === 401);

        // Exactly 1 must succeed under CAS atomicity
        expect(successfulResponses.length).toBe(1);
        expect(failedResponses.length).toBe(9);

        // The successful response must contain a valid, genuinely new token pair
        const successData =
          successfulResponses[0].body.data || successfulResponses[0].body;
        expect(successData.accessToken).toBeDefined();
        expect(successData.refreshToken).toBeDefined();
        expect(successData.refreshToken).not.toBe(raceRefreshToken);
      },
      20000,
    );

    it('replacement-token validity: rotated replacement token works once, then replay fails', async () => {
      const isolatedUser = {
        phone: `03${Date.now().toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Replacement Test Owner',
        organizationName: `Replacement Test Org ${Date.now()}`,
      };

      const reg = await request(BASE_URL)
        .post('/auth/register/owner')
        .send(isolatedUser);
      expect(reg.status).toBe(201);
      const regData = reg.body.data || reg.body;

      // 1. Rotate to get Token B
      const firstRefresh = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: regData.refreshToken });
      expect(firstRefresh.status).toBe(200);
      const firstData = firstRefresh.body.data || firstRefresh.body;
      const replacementToken = firstData.refreshToken;

      // 2. Token B should work to get Token C
      const secondRefresh = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: replacementToken });
      expect(secondRefresh.status).toBe(200);
      const secondData = secondRefresh.body.data || secondRefresh.body;
      expect(secondData.accessToken).toBeDefined();
      expect(secondData.refreshToken).not.toBe(replacementToken);

      // 3. Replay of Token B must now fail with 401
      const replayTokenB = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: replacementToken });
      expect(replayTokenB.status).toBe(401);
    });

    it('logout revocation: logging out invalidates the refresh token', async () => {
      const logoutUser = {
        phone: `03${Date.now().toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Logout Test Owner',
        organizationName: `Logout Test Org ${Date.now()}`,
      };

      const reg = await request(BASE_URL)
        .post('/auth/register/owner')
        .send(logoutUser);
      expect(reg.status).toBe(201);
      const regData = reg.body.data || reg.body;
      const userAccessToken = regData.accessToken;
      const userRefreshToken = regData.refreshToken;

      // Call logout endpoint (requires valid JWT access token in header)
      const logoutRes = await request(BASE_URL)
        .post('/auth/logout')
        .set('Authorization', `Bearer ${userAccessToken}`)
        .send({ refreshToken: userRefreshToken });
      expect(logoutRes.status).toBe(200);

      // Attempt to refresh using the logged-out refresh token -> 401
      const refreshAfterLogout = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: userRefreshToken });
      expect(refreshAfterLogout.status).toBe(401);
    });

    it('invalid/random token: fabricated refresh token is rejected with 401', async () => {
      const randomFakeToken = crypto.randomBytes(40).toString('hex');

      const response = await request(BASE_URL)
        .post('/auth/refresh')
        .send({ refreshToken: randomFakeToken });

      expect(response.status).toBe(401);
    });
  });

  describe('Phase 3 — RBAC / Privilege Escalation', () => {
    let orgAOwnerToken: string;
    let orgAOwnerOrgId: string;
    let orgASalesmanToken: string;
    let orgASalesmanMembershipId: string;

    let orgBOwnerToken: string;
    let orgBOwnerOrgId: string;
    let orgBSalesmanMembershipId: string;

    beforeAll(async () => {
      // 1. Setup Organization A with an Owner and a Salesman
      const ownerA = {
        phone: `03${Date.now().toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Org A Owner',
        organizationName: `Org A ${Date.now()}`,
      };
      const resOwnerA = await request(BASE_URL)
        .post('/auth/register/owner')
        .send(ownerA);
      expect(resOwnerA.status).toBe(201);
      const dataOwnerA = resOwnerA.body.data || resOwnerA.body;
      orgAOwnerToken = dataOwnerA.accessToken;
      orgAOwnerOrgId = dataOwnerA.organization.id;
      const joinCodeA = dataOwnerA.organization.joinCode;

      const salesmanA = {
        phone: `03${(Date.now() + 1).toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Org A Salesman',
        joinCode: joinCodeA,
      };
      const resSalesmanA = await request(BASE_URL)
        .post('/auth/register/salesman')
        .send(salesmanA);
      expect(resSalesmanA.status).toBe(201);
      const dataSalesmanA = resSalesmanA.body.data || resSalesmanA.body;
      orgASalesmanToken = dataSalesmanA.accessToken;
      orgASalesmanMembershipId = dataSalesmanA.user.membershipId;

      // 2. Setup Organization B with an Owner and a Salesman
      const ownerB = {
        phone: `03${(Date.now() + 2).toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Org B Owner',
        organizationName: `Org B ${Date.now()}`,
      };
      const resOwnerB = await request(BASE_URL)
        .post('/auth/register/owner')
        .send(ownerB);
      expect(resOwnerB.status).toBe(201);
      const dataOwnerB = resOwnerB.body.data || resOwnerB.body;
      orgBOwnerToken = dataOwnerB.accessToken;
      orgBOwnerOrgId = dataOwnerB.organization.id;
      const joinCodeB = dataOwnerB.organization.joinCode;

      const salesmanB = {
        phone: `03${(Date.now() + 3).toString().slice(-9)}`,
        password: 'TestPassword123!',
        fullName: 'Org B Salesman',
        joinCode: joinCodeB,
      };
      const resSalesmanB = await request(BASE_URL)
        .post('/auth/register/salesman')
        .send(salesmanB);
      expect(resSalesmanB.status).toBe(201);
      const dataSalesmanB = resSalesmanB.body.data || resSalesmanB.body;
      orgBSalesmanMembershipId = dataSalesmanB.user.membershipId;
    });

    it('1. Salesman owner-endpoint attacks: genuine salesman JWT attempting owner-only endpoints is rejected with 403', async () => {
      // Endpoint 1: regenerate join code (owner only)
      const resJoinCode = await request(BASE_URL)
        .post('/organizations/join-code/regenerate')
        .set('Authorization', `Bearer ${orgASalesmanToken}`)
        .send();
      expect(resJoinCode.status).toBe(403);

      // Endpoint 2: reset member password (owner only)
      const resReset = await request(BASE_URL)
        .post(`/auth/members/${orgASalesmanMembershipId}/reset-password`)
        .set('Authorization', `Bearer ${orgASalesmanToken}`)
        .send({ newPassword: 'NewHackedPassword123!' });
      expect(resReset.status).toBe(403);
    });

    it('2. Forged role claim: modifying role: "salesman" -> "owner" without resigning fails with 401', async () => {
      const forgedRoleToken = tamperWithPayload(orgASalesmanToken, {
        role: 'owner',
      });

      // Attempt owner-only endpoint with forged role token
      const response = await request(BASE_URL)
        .post('/organizations/join-code/regenerate')
        .set('Authorization', `Bearer ${forgedRoleToken}`)
        .send();

      expect(response.status).toBe(401);
    });

    it('3. Cross-org owner attack: Owner A attempting to manipulate Org B member or resources is rejected (404/403)', async () => {
      // Owner A attempts to reset Org B's member password
      const resCrossReset = await request(BASE_URL)
        .post(`/auth/members/${orgBSalesmanMembershipId}/reset-password`)
        .set('Authorization', `Bearer ${orgAOwnerToken}`)
        .send({ newPassword: 'AttackerTakeover123!' });

      // Should be 404 (or 403) - backend raises NotFoundException('Member not found in current organization')
      expect([403, 404]).toContain(resCrossReset.status);
    });

    it('4. Fake role header: injecting X-Role: owner does not elevate salesman privileges (403)', async () => {
      const response = await request(BASE_URL)
        .post('/organizations/join-code/regenerate')
        .set('Authorization', `Bearer ${orgASalesmanToken}`)
        .set('X-Role', 'owner')
        .set('x-user-role', 'owner')
        .send();

      expect(response.status).toBe(403);
    });

    it('5. Fake role body: injecting { role: "owner" } in body does not elevate salesman privileges (403)', async () => {
      const response = await request(BASE_URL)
        .post('/organizations/join-code/regenerate')
        .set('Authorization', `Bearer ${orgASalesmanToken}`)
        .send({ role: 'owner' });

      expect(response.status).toBe(403);
    });

    it('6. Membership manipulation: tampered membershipId in JWT without signature is rejected (401)', async () => {
      const tamperedMembershipToken = tamperWithPayload(orgAOwnerToken, {
        membershipId: orgBSalesmanMembershipId,
      });

      const response = await request(BASE_URL)
        .post('/organizations/join-code/regenerate')
        .set('Authorization', `Bearer ${tamperedMembershipToken}`)
        .send();

      expect(response.status).toBe(401);
    });

    it('7. Organization manipulation: attempting to switch or manipulate Org B with Org A token is rejected (401/403)', async () => {
      // Owner A attempts to switch context to Org B
      const response = await request(BASE_URL)
        .post('/auth/switch-org')
        .set('Authorization', `Bearer ${orgAOwnerToken}`)
        .send({ organizationId: orgBOwnerOrgId });

      // User does not belong to Org B -> 401 Unauthorized
      expect(response.status).toBe(401);
    });

    it('8. Owner legitimate access: genuine Owner A accessing owner-only endpoints succeeds (200)', async () => {
      const response = await request(BASE_URL)
        .post('/organizations/join-code/regenerate')
        .set('Authorization', `Bearer ${orgAOwnerToken}`)
        .send();

      expect(response.status).toBe(200);
      const data = response.body.data || response.body;
      expect(data.joinCode).toBeDefined();
    });
  });
});

function base64Url(value: string): string {
  return Buffer.from(value)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function createJwt(
  payload: Record<string, unknown>,
  secret: string,
  expiresInSeconds = 900,
): string {
  const header = {
    alg: 'HS256',
    typ: 'JWT',
  };

  const now = Math.floor(Date.now() / 1000);

  const completePayload = {
    ...payload,
    iat: now,
    exp: now + expiresInSeconds,
  };

  const encodedHeader = base64Url(JSON.stringify(header));
  const encodedPayload = base64Url(JSON.stringify(completePayload));

  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const signature = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

  return `${signingInput}.${signature}`;
}

function tamperWithPayload(
  token: string,
  changes: Record<string, unknown>,
): string {
  const [header, payload, signature] = token.split('.');

  const decodedPayload = JSON.parse(
    Buffer.from(payload, 'base64url').toString('utf8'),
  );

  const modifiedPayload = {
    ...decodedPayload,
    ...changes,
  };

  return `${header}.${base64Url(JSON.stringify(modifiedPayload))}.${signature}`;
}
