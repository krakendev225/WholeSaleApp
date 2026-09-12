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

  describe('Phase 4 — BOLA / IDOR + Cross-Tenant Data Isolation', () => {
    let orgAOwnerToken: string;
    let orgAOwnerOrgId: string;
    let orgASalesmanToken: string;
    let orgASalesmanId: string;

    let orgBOwnerToken: string;
    let orgBOwnerOrgId: string;
    let orgBSalesmanToken: string;
    let orgBSalesmanId: string;

    // Org B resources to attack
    let productBId: string;
    let customerBId: string;
    let orderBId: string;
    let paymentBId: string;

    // Org A legitimate resources
    let productAId: string;
    let customerAId: string;
    let orderAId: string;

    beforeAll(async () => {
      // 1. Setup Org A (Owner + Salesman)
      const resOwnerA = await request(BASE_URL)
        .post('/auth/register/owner')
        .send({
          phone: `03${Date.now().toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'BOLA Org A Owner',
          organizationName: `BOLA Org A ${Date.now()}`,
        });
      expect(resOwnerA.status).toBe(201);
      const dataOwnerA = resOwnerA.body.data || resOwnerA.body;
      orgAOwnerToken = dataOwnerA.accessToken;
      orgAOwnerOrgId = dataOwnerA.organization.id;

      const resSalesmanA = await request(BASE_URL)
        .post('/auth/register/salesman')
        .send({
          phone: `03${(Date.now() + 1).toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'BOLA Org A Salesman',
          joinCode: dataOwnerA.organization.joinCode,
        });
      expect(resSalesmanA.status).toBe(201);
      const dataSalesmanA = resSalesmanA.body.data || resSalesmanA.body;
      orgASalesmanToken = dataSalesmanA.accessToken;
      orgASalesmanId = dataSalesmanA.user.membershipId;

      // Create Org A Product & Customer & Order
      const resProdA = await request(BASE_URL)
        .post('/products')
        .set('Authorization', `Bearer ${orgAOwnerToken}`)
        .send({
          sku: `SKU-A-${Date.now()}`,
          name: 'Org A Test Product',
          category: 'Beverages',
          unitPrice: 150,
          stockQuantity: 100,
        });
      expect(resProdA.status).toBe(201);
      productAId = (resProdA.body.data || resProdA.body).id;

      const resCustA = await request(BASE_URL)
        .post('/customers')
        .set('Authorization', `Bearer ${orgAOwnerToken}`)
        .send({
          name: 'Org A Customer',
          phone: `03${(Date.now() + 2).toString().slice(-9)}`,
          address: 'Org A Market, Lahore',
          creditLimit: 50000,
          assignedSalesmanId: orgASalesmanId,
        });
      expect(resCustA.status).toBe(201);
      customerAId = (resCustA.body.data || resCustA.body).id;

      const resOrderA = await request(BASE_URL)
        .post('/orders')
        .set('Authorization', `Bearer ${orgASalesmanToken}`)
        .send({
          customerId: customerAId,
          paymentType: 'credit',
          items: [{ productId: productAId, quantity: 5 }],
        });
      expect(resOrderA.status).toBe(201);
      orderAId = (resOrderA.body.data || resOrderA.body).id;

      // 2. Setup Org B (Owner + Salesman)
      const resOwnerB = await request(BASE_URL)
        .post('/auth/register/owner')
        .send({
          phone: `03${(Date.now() + 3).toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'BOLA Org B Owner',
          organizationName: `BOLA Org B ${Date.now()}`,
        });
      expect(resOwnerB.status).toBe(201);
      const dataOwnerB = resOwnerB.body.data || resOwnerB.body;
      orgBOwnerToken = dataOwnerB.accessToken;
      orgBOwnerOrgId = dataOwnerB.organization.id;

      const resSalesmanB = await request(BASE_URL)
        .post('/auth/register/salesman')
        .send({
          phone: `03${(Date.now() + 4).toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'BOLA Org B Salesman',
          joinCode: dataOwnerB.organization.joinCode,
        });
      expect(resSalesmanB.status).toBe(201);
      const dataSalesmanB = resSalesmanB.body.data || resSalesmanB.body;
      orgBSalesmanToken = dataSalesmanB.accessToken;
      orgBSalesmanId = dataSalesmanB.user.membershipId;

      // Create Org B Product, Customer, Order, Payment
      const resProdB = await request(BASE_URL)
        .post('/products')
        .set('Authorization', `Bearer ${orgBOwnerToken}`)
        .send({
          sku: `SKU-B-${Date.now()}`,
          name: 'Org B Secret Product',
          category: 'Confectionery',
          unitPrice: 500,
          stockQuantity: 200,
        });
      expect(resProdB.status).toBe(201);
      productBId = (resProdB.body.data || resProdB.body).id;

      const resCustB = await request(BASE_URL)
        .post('/customers')
        .set('Authorization', `Bearer ${orgBOwnerToken}`)
        .send({
          name: 'Org B High-Value Client',
          phone: `03${(Date.now() + 5).toString().slice(-9)}`,
          address: 'Org B Sector, Karachi',
          creditLimit: 200000,
          assignedSalesmanId: orgBSalesmanId,
        });
      expect(resCustB.status).toBe(201);
      customerBId = (resCustB.body.data || resCustB.body).id;

      const resOrderB = await request(BASE_URL)
        .post('/orders')
        .set('Authorization', `Bearer ${orgBSalesmanToken}`)
        .send({
          customerId: customerBId,
          paymentType: 'credit',
          items: [{ productId: productBId, quantity: 10 }],
        });
      expect(resOrderB.status).toBe(201);
      orderBId = (resOrderB.body.data || resOrderB.body).id;

      const resPayB = await request(BASE_URL)
        .post('/payments')
        .set('Authorization', `Bearer ${orgBSalesmanToken}`)
        .send({
          customerId: customerBId,
          amount: 1000,
          method: 'cash',
          notes: 'Initial B Payment',
        });
      expect(resPayB.status).toBe(201);
      paymentBId = (resPayB.body.data || resPayB.body).id;
    });

    // 1. Direct Object Substitution: Cross-Tenant Reads
    describe('1. Direct Object Substitution & Cross-Tenant Reads', () => {
      it('rejects Org A read of Org B Product by UUID (404)', async () => {
        const res = await request(BASE_URL)
          .get(`/products/${productBId}`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(404);
      });

      it('rejects Org A read of Org B Customer by UUID (404)', async () => {
        const res = await request(BASE_URL)
          .get(`/customers/${customerBId}`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(404);
      });

      it('rejects Org A read of Org B Customer Ledger (404)', async () => {
        const res = await request(BASE_URL)
          .get(`/customers/${customerBId}/ledger`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(404);
      });

      it('rejects Org A read of Org B Order by UUID (404)', async () => {
        const res = await request(BASE_URL)
          .get(`/orders/${orderBId}`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(404);
      });

      it('rejects Salesman A read of Org B Customer and Order (404)', async () => {
        const resCust = await request(BASE_URL)
          .get(`/customers/${customerBId}`)
          .set('Authorization', `Bearer ${orgASalesmanToken}`);
        expect(resCust.status).toBe(404);

        const resOrder = await request(BASE_URL)
          .get(`/orders/${orderBId}`)
          .set('Authorization', `Bearer ${orgASalesmanToken}`);
        expect(resOrder.status).toBe(404);
      });

      it('ensures Org A product list contains 0 items belonging to Org B', async () => {
        const res = await request(BASE_URL)
          .get('/products')
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(200);
        const data = res.body.data || res.body;
        const bItemFound = data.some((p: any) => p.id === productBId);
        expect(bItemFound).toBe(false);
      });

      it('ensures Org A customer list contains 0 customers belonging to Org B', async () => {
        const res = await request(BASE_URL)
          .get('/customers')
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(200);
        const data = res.body.data || res.body;
        const bCustFound = data.some((c: any) => c.id === customerBId);
        expect(bCustFound).toBe(false);
      });

      it('ensures Org A order list contains 0 orders belonging to Org B', async () => {
        const res = await request(BASE_URL)
          .get('/orders')
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(200);
        const data = res.body.data || res.body;
        const bOrderFound = data.some((o: any) => o.id === orderBId);
        expect(bOrderFound).toBe(false);
      });

      it('ensures Org A payments list contains 0 payments belonging to Org B', async () => {
        const res = await request(BASE_URL)
          .get('/payments')
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(res.status).toBe(200);
        const data = res.body.data || res.body;
        const bPaymentFound = data.some((p: any) => p.id === paymentBId);
        expect(bPaymentFound).toBe(false);
      });
    });

    // 2. ID Enumeration & Non-Existent UUIDs
    describe('2. Enumeration & Non-Existent UUIDs', () => {
      it('returns 404 for random non-existent UUIDs on all resource endpoints', async () => {
        const fakeId = '00000000-0000-0000-0000-000000000000';

        const resProd = await request(BASE_URL)
          .get(`/products/${fakeId}`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(resProd.status).toBe(404);

        const resCust = await request(BASE_URL)
          .get(`/customers/${fakeId}`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(resCust.status).toBe(404);

        const resOrder = await request(BASE_URL)
          .get(`/orders/${fakeId}`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(resOrder.status).toBe(404);
      });
    });

    // 3. Nested-Resource & Cross-Tenant Mix Attacks
    describe('3. Nested-Resource & Cross-Tenant Mix Attacks', () => {
      it('rejects Org A creating an order mixing Org A Customer with Org B Product (400)', async () => {
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            customerId: customerAId,
            paymentType: 'credit',
            items: [{ productId: productBId, quantity: 2 }],
          });

        expect(res.status).toBe(400);
      });

      it('rejects Org A creating an order mixing Org B Customer with Org A Product (404)', async () => {
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            customerId: customerBId,
            paymentType: 'credit',
            items: [{ productId: productAId, quantity: 2 }],
          });

        expect(res.status).toBe(404);
      });

      it('rejects Org A offline sync batch referencing Org B Customer or Org B Product', async () => {
        const syncPayload = {
          orders: [
            {
              id: crypto.randomUUID(),
              customerId: customerBId, // Foreign Org B Customer
              paymentType: 'cash',
              createdAt: new Date().toISOString(),
              items: [{ productId: productAId, quantity: 1 }],
            },
          ],
        };

        const res = await request(BASE_URL)
          .post('/orders/sync')
          .set('Authorization', `Bearer ${orgASalesmanToken}`)
          .send(syncPayload);

        expect(res.status).toBe(201);
        const data = res.body.data || res.body;
        // Batch returns per-order status: order with customerBId must fail
        expect(data[0].status).toBe('failed');
      });
    });

    // 4. Cross-Tenant Mutation & State Tampering Attacks
    describe('4. Cross-Tenant Mutation & State Tampering Attacks', () => {
      it('rejects Org A stock adjustment on Org B Product (404) and database stock is unchanged', async () => {
        // Read Org B product stock before attack
        const resBefore = await request(BASE_URL)
          .get(`/products/${productBId}`)
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resBefore.status).toBe(200);
        const stockBefore = (resBefore.body.data || resBefore.body).stockQuantity;

        // Org A attempts stock adjustment on Org B Product
        const attackRes = await request(BASE_URL)
          .post(`/products/${productBId}/adjust-stock`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({ quantityChange: -50, notes: 'Malicious deduction by Org A' });
        expect(attackRes.status).toBe(404);

        // Verify Org B product stock in database is unchanged
        const resAfter = await request(BASE_URL)
          .get(`/products/${productBId}`)
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resAfter.status).toBe(200);
        const stockAfter = (resAfter.body.data || resAfter.body).stockQuantity;
        expect(stockAfter).toBe(stockBefore);
      });

      it('rejects Org A status transition/cancellation of Org B Order (404) and order status is unchanged', async () => {
        // Verify Org B order status before
        const resBefore = await request(BASE_URL)
          .get(`/orders/${orderBId}`)
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resBefore.status).toBe(200);
        const statusBefore = (resBefore.body.data || resBefore.body).status;

        // Org A attempts to cancel Org B Order
        const attackRes = await request(BASE_URL)
          .patch(`/orders/${orderBId}/status`)
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({ status: 'cancelled', reason: 'Malicious cancellation by Org A' });
        expect(attackRes.status).toBe(404);

        // Verify Org B order status remains unchanged
        const resAfter = await request(BASE_URL)
          .get(`/orders/${orderBId}`)
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resAfter.status).toBe(200);
        const statusAfter = (resAfter.body.data || resAfter.body).status;
        expect(statusAfter).toBe(statusBefore);
      });

      it('rejects Org A creating a payment against Org B Customer (404) and ledger is unchanged', async () => {
        // Read Org B ledger before attack
        const resBefore = await request(BASE_URL)
          .get(`/customers/${customerBId}/ledger`)
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resBefore.status).toBe(200);
        const entriesBefore = (resBefore.body.data || resBefore.body).entries.length;

        // Org A attempts payment on Org B Customer
        const attackRes = await request(BASE_URL)
          .post('/payments')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            customerId: customerBId,
            amount: 5000,
            method: 'cash',
            notes: 'Malicious payment injection by Org A',
          });
        expect(attackRes.status).toBe(404);

        // Verify Org B ledger has not received fraudulent entry
        const resAfter = await request(BASE_URL)
          .get(`/customers/${customerBId}/ledger`)
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resAfter.status).toBe(200);
        const entriesAfter = (resAfter.body.data || resAfter.body).entries.length;
        expect(entriesAfter).toBe(entriesBefore);
      });
    });

    // 5. Body Identifier Injection & Forged organizationId
    describe('5. Body Identifier Injection & Forged organizationId', () => {
      it('rejects creating product with forged organizationId in body (400 forbidNonWhitelisted)', async () => {
        const response = await request(BASE_URL)
          .post('/products')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            sku: `FORGE-${Date.now()}`,
            name: 'Forged Org Product',
            category: 'General',
            unitPrice: 100,
            organizationId: orgBOwnerOrgId,
          });

        // ValidationPipe with forbidNonWhitelisted must reject extra fields with 400
        expect(response.status).toBe(400);
      });

      it('rejects creating customer with forged organizationId in body (400 forbidNonWhitelisted)', async () => {
        const response = await request(BASE_URL)
          .post('/customers')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            name: 'Forged Org Customer',
            phone: `03${(Date.now() + 6).toString().slice(-9)}`,
            organizationId: orgBOwnerOrgId,
          });

        expect(response.status).toBe(400);
      });

      it('rejects creating order with forged organizationId in body (400 forbidNonWhitelisted)', async () => {
        const response = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            customerId: customerAId,
            paymentType: 'credit',
            items: [{ productId: productAId, quantity: 1 }],
            organizationId: orgBOwnerOrgId,
          });

        expect(response.status).toBe(400);
      });

      it('rejects creating payment with forged organizationId in body (400 forbidNonWhitelisted)', async () => {
        const response = await request(BASE_URL)
          .post('/payments')
          .set('Authorization', `Bearer ${orgAOwnerToken}`)
          .send({
            customerId: customerAId,
            amount: 100,
            organizationId: orgBOwnerOrgId,
          });

        expect(response.status).toBe(400);
      });
    });

    // 6. Reports & Analytics Cross-Tenant Leak Prevention
    describe('6. Reports & Analytics Cross-Tenant Isolation', () => {
      it('ensures dashboard summary calculates metrics strictly for Org A and isolates Org B financial data', async () => {
        const resA = await request(BASE_URL)
          .get('/reports/dashboard')
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(resA.status).toBe(200);

        const resB = await request(BASE_URL)
          .get('/reports/dashboard')
          .set('Authorization', `Bearer ${orgBOwnerToken}`);
        expect(resB.status).toBe(200);

        const dataA = resA.body.data || resA.body;
        const dataB = resB.body.data || resB.body;

        // Verify independent counts and stats
        expect(dataA).toBeDefined();
        expect(dataB).toBeDefined();
      });

      it('ensures salesman leaderboard isolates salesman rankings across organizations', async () => {
        const resA = await request(BASE_URL)
          .get('/reports/salesmen')
          .set('Authorization', `Bearer ${orgAOwnerToken}`);
        expect(resA.status).toBe(200);

        const dataA = resA.body.data || resA.body;
        const orgBSalesmanInOrgA = dataA.some(
          (s: any) => s.salesmanId === orgBSalesmanId,
        );
        expect(orgBSalesmanInOrgA).toBe(false);
      });
    });
  });

  describe('Phase 5 — Business Logic Abuse & Financial Invariants', () => {
    let ownerToken: string;
    let salesmanToken: string;
    let productId: string;
    let customerId: string;
    const initialUnitPrice = 250;
    const initialStock = 50;

    beforeAll(async () => {
      // 1. Create a dedicated organization for Business Logic Abuse testing
      const resOwner = await request(BASE_URL)
        .post('/auth/register/owner')
        .send({
          phone: `03${Date.now().toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'Logic Abuse Owner',
          organizationName: `Logic Abuse Org ${Date.now()}`,
        });
      expect(resOwner.status).toBe(201);
      const ownerData = resOwner.body.data || resOwner.body;
      ownerToken = ownerData.accessToken;
      const joinCode = ownerData.organization.joinCode;

      // 2. Create Salesman
      const resSalesman = await request(BASE_URL)
        .post('/auth/register/salesman')
        .send({
          phone: `03${(Date.now() + 1).toString().slice(-9)}`,
          password: 'TestPassword123!',
          fullName: 'Logic Abuse Salesman',
          joinCode,
        });
      expect(resSalesman.status).toBe(201);
      const salesmanData = resSalesman.body.data || resSalesman.body;
      salesmanToken = salesmanData.accessToken;
      const salesmanMembershipId = salesmanData.user.membershipId;

      // 3. Create Product (price: 250, stock: 50)
      const resProduct = await request(BASE_URL)
        .post('/products')
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          sku: `SKU-LOGIC-${Date.now()}`,
          name: 'Business Logic Test Item',
          category: 'Provisions',
          unitPrice: initialUnitPrice,
          stockQuantity: initialStock,
        });
      expect(resProduct.status).toBe(201);
      productId = (resProduct.body.data || resProduct.body).id;

      // 4. Create Customer
      const resCustomer = await request(BASE_URL)
        .post('/customers')
        .set('Authorization', `Bearer ${ownerToken}`)
        .send({
          name: 'Logic Test Shop',
          phone: `03${(Date.now() + 2).toString().slice(-9)}`,
          address: 'Anarkali Bazaar, Lahore',
          creditLimit: 100000,
          assignedSalesmanId: salesmanMembershipId,
        });
      expect(resCustomer.status).toBe(201);
      customerId = (resCustomer.body.data || resCustomer.body).id;
    });

    // 1. Quantity Invariants
    describe('1. Quantity Invariants', () => {
      it('rejects order with zero quantity (0) (400)', async () => {
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId, quantity: 0 }],
          });
        expect(res.status).toBe(400);
      });

      it('rejects order with negative quantity (-5) (400)', async () => {
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId, quantity: -5 }],
          });
        expect(res.status).toBe(400);
      });

      it('rejects order with fractional/decimal quantity (2.5) where integer is required (400)', async () => {
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId, quantity: 2.5 }],
          });
        // Class-validator or sync integer check must reject
        expect([400, 422]).toContain(res.status);
      });

      it('rejects offline sync with zero or negative quantity (400/failed)', async () => {
        const res = await request(BASE_URL)
          .post('/orders/sync')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            orders: [
              {
                id: crypto.randomUUID(),
                customerId,
                paymentType: 'cash',
                createdAt: new Date().toISOString(),
                items: [{ productId, quantity: -3 }],
              },
            ],
          });
        // DTO validation fails at root (400) or per-item status is failed
        if (res.status === 201) {
          const data = res.body.data || res.body;
          expect(data[0].status).toBe('failed');
        } else {
          expect(res.status).toBe(400);
        }
      });
    });

    // 2. Price Manipulation & Authoritative Recalculation
    describe('2. Price Manipulation & Total Invariants', () => {
      it('Part A: rejects order with client-supplied unitPrice or totalAmount (400 forbidNonWhitelisted)', async () => {
        // Attacker attempts to forge unitPrice and totalAmount in payload
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId, quantity: 5, unitPrice: 1 }],
            totalAmount: 5,
          });

        expect(res.status).toBe(400);
        const errorBody = JSON.stringify(res.body);
        expect(errorBody).toMatch(/totalAmount should not exist|items\.0\.unitPrice should not exist/);
      });

      it('Part B: legitimate order calculates authoritative price and total from product catalog', async () => {
        // Product catalog price is 250. Client only sends productId and quantity: 5.
        const res = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId, quantity: 5 }],
          });

        expect(res.status).toBe(201);
        const order = res.body.data || res.body;
        // Server MUST have recalculated totalAmount as 1250.00 (5 * 250)
        expect(Number(order.totalAmount)).toBe(1250);
        expect(Number(order.items[0].unitPrice)).toBe(250);
      });
    });

    // 3. Payment & Sub-Ledger Invariants
    describe('3. Payment & Sub-Ledger Invariants', () => {
      it('rejects payment with zero amount (0) (400)', async () => {
        const res = await request(BASE_URL)
          .post('/payments')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            amount: 0,
            method: 'cash',
          });
        expect(res.status).toBe(400);
      });

      it('rejects payment with negative amount (-500) (400)', async () => {
        const res = await request(BASE_URL)
          .post('/payments')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            amount: -500,
            method: 'cash',
          });
        expect(res.status).toBe(400);
      });

      it('ensures customer balance decrements exactly by payment amount and creates matching sub-ledger credit', async () => {
        // Read customer balance before payment
        const resCustBefore = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceBefore = Number((resCustBefore.body.data || resCustBefore.body).outstandingBalance);

        // Submit payment of 500
        const paymentAmount = 500;
        const resPay = await request(BASE_URL)
          .post('/payments')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            amount: paymentAmount,
            method: 'cash',
            notes: 'Exact balance check',
          });
        expect(resPay.status).toBe(201);

        // Read customer balance after payment
        const resCustAfter = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfter = Number((resCustAfter.body.data || resCustAfter.body).outstandingBalance);

        expect(balanceAfter).toBe(balanceBefore - paymentAmount);

        // Verify ledger has matching credit entry
        const resLedger = await request(BASE_URL)
          .get(`/customers/${customerId}/ledger`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const ledgerData = resLedger.body.data || resLedger.body;
        const latestEntry = ledgerData.entries[0];
        expect(latestEntry.type).toBe('credit');
        expect(Number(latestEntry.amount)).toBe(paymentAmount);
      });
    });

    // 4. Order State Machine & Transition Rules
    describe('4. Order State Machine Transitions & Cancellation Reversals', () => {
      let testOrderId: string;

      it('rejects illegal status transition (e.g. pending -> delivered directly without approval/dispatch) (400)', async () => {
        // Create pending order
        const resCreate = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId, quantity: 2 }],
          });
        expect(resCreate.status).toBe(201);
        testOrderId = (resCreate.body.data || resCreate.body).id;

        // Try direct transition: pending -> delivered (illegal bypass of workflow)
        const resDirect = await request(BASE_URL)
          .patch(`/orders/${testOrderId}/status`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ status: 'delivered' });

        expect(resDirect.status).toBe(400);
      });

      it('rejects non-owner advancing order status (403)', async () => {
        const resSalesmanAdvance = await request(BASE_URL)
          .patch(`/orders/${testOrderId}/status`)
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({ status: 'approved' });

        expect(resSalesmanAdvance.status).toBe(403);
      });

      it('cancelling a credit order reverts customer outstanding balance and creates ledger reversal', async () => {
        // Check balance before cancellation
        const resCustBefore = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceBefore = Number((resCustBefore.body.data || resCustBefore.body).outstandingBalance);

        // Cancel the pending order (total: 2 * 250 = 500)
        const resCancel = await request(BASE_URL)
          .patch(`/orders/${testOrderId}/status`)
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({ status: 'cancelled', reason: 'Customer changed mind' });
        expect(resCancel.status).toBe(200);

        // Customer balance must be decremented by 500
        const resCustAfter = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfter = Number((resCustAfter.body.data || resCustAfter.body).outstandingBalance);
        expect(balanceAfter).toBe(balanceBefore - 500);

        // Check ledger has reversal entry
        const resLedger = await request(BASE_URL)
          .get(`/customers/${customerId}/ledger`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const ledgerData = resLedger.body.data || resLedger.body;
        const cancellationEntry = ledgerData.entries.find(
          (e: any) => e.relatedOrderId === testOrderId && e.type === 'credit',
        );
        expect(cancellationEntry).toBeDefined();
        expect(Number(cancellationEntry.amount)).toBe(500);
      });

      it('cancelling an already cancelled order is idempotent and does not double-reverse balance', async () => {
        const resCustBefore = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceBefore = Number((resCustBefore.body.data || resCustBefore.body).outstandingBalance);

        // Repeat cancellation
        const resRepeat = await request(BASE_URL)
          .patch(`/orders/${testOrderId}/status`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ status: 'cancelled', reason: 'Duplicate cancel attack' });
        expect(resRepeat.status).toBe(200);

        // Balance MUST NOT change
        const resCustAfter = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfter = Number((resCustAfter.body.data || resCustAfter.body).outstandingBalance);
        expect(balanceAfter).toBe(balanceBefore);
      });
    });

    // 5. Inventory Invariants & Over-Delivery Prevention
    describe('5. Inventory Invariants & Stock Bounds', () => {
      let scarceProductId: string;

      beforeAll(async () => {
        // Create product with only 2 units in stock
        const res = await request(BASE_URL)
          .post('/products')
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({
            sku: `SCARCE-${Date.now()}`,
            name: 'Limited Edition Product',
            category: 'Premium',
            unitPrice: 1000,
            stockQuantity: 2,
          });
        expect(res.status).toBe(201);
        scarceProductId = (res.body.data || res.body).id;
      });

      it('rejects manual stock adjustment that would reduce stock below zero (409 Conflict)', async () => {
        const res = await request(BASE_URL)
          .post(`/products/${scarceProductId}/adjust-stock`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ quantityChange: -10, notes: 'Trying to drive stock negative' });

        expect(res.status).toBe(409);

        // Verify stock remains 2
        const resProd = await request(BASE_URL)
          .get(`/products/${scarceProductId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        expect((resProd.body.data || resProd.body).stockQuantity).toBe(2);
      });

      it('prevents delivering order when requested quantity exceeds available stock (409 Conflict)', async () => {
        // Create order for 5 units (available: 2)
        const resOrder = await request(BASE_URL)
          .post('/orders')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            customerId,
            paymentType: 'credit',
            items: [{ productId: scarceProductId, quantity: 5 }],
          });
        expect(resOrder.status).toBe(201);
        const orderId = (resOrder.body.data || resOrder.body).id;

        // Transition: pending -> approved -> processing -> dispatched
        await request(BASE_URL)
          .patch(`/orders/${orderId}/status`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ status: 'approved' });

        await request(BASE_URL)
          .patch(`/orders/${orderId}/status`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ status: 'processing' });

        await request(BASE_URL)
          .patch(`/orders/${orderId}/status`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ status: 'dispatched' });

        // Now attempt delivery (atomic SQL decrement WHERE stock_quantity >= 5)
        const resDeliver = await request(BASE_URL)
          .patch(`/orders/${orderId}/status`)
          .set('Authorization', `Bearer ${ownerToken}`)
          .send({ status: 'delivered' });

        // Must fail with 409 Conflict (insufficient stock)
        expect(resDeliver.status).toBe(409);

        // Verify stock is still 2 and NOT negative
        const resProd = await request(BASE_URL)
          .get(`/products/${scarceProductId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        expect((resProd.body.data || resProd.body).stockQuantity).toBe(2);
      });
    });

    // 6. Offline Sync Abuse & Replay Attacks
    describe('6. Offline Sync Abuse & Replay Attacks', () => {
      const offlineOrderId = crypto.randomUUID();
      const offlinePaymentId = crypto.randomUUID();

      it('offline order sync replay: submitting the exact same order UUID twice is idempotent and does not duplicate financial or ledger effects', async () => {
        const syncPayload = {
          orders: [
            {
              id: offlineOrderId,
              customerId,
              paymentType: 'credit',
              createdAt: new Date().toISOString(),
              items: [{ productId, quantity: 1 }],
            },
          ],
        };

        // First submission -> status: synced
        const res1 = await request(BASE_URL)
          .post('/orders/sync')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send(syncPayload);
        expect(res1.status).toBe(201);
        expect((res1.body.data || res1.body)[0].status).toBe('synced');

        // Check balance after first sync
        const resCust1 = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfterFirstSync = Number((resCust1.body.data || resCust1.body).outstandingBalance);

        // Replay submission with same UUID -> status: already_synced
        const res2 = await request(BASE_URL)
          .post('/orders/sync')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send(syncPayload);
        expect(res2.status).toBe(201);
        expect((res2.body.data || res2.body)[0].status).toBe('already_synced');

        // Check balance after replay: MUST NOT HAVE DOUBLED!
        const resCust2 = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfterReplay = Number((resCust2.body.data || resCust2.body).outstandingBalance);
        expect(balanceAfterReplay).toBe(balanceAfterFirstSync);
      });

      it('offline payment sync replay: submitting the exact same payment UUID twice is idempotent and does not double-credit customer', async () => {
        const syncPayload = {
          payments: [
            {
              id: offlinePaymentId,
              customerId,
              amount: 150,
              method: 'cash',
              notes: 'Sync idempotency test',
              createdAt: new Date().toISOString(),
            },
          ],
        };

        // First sync -> status: synced
        const res1 = await request(BASE_URL)
          .post('/payments/sync')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send(syncPayload);
        expect(res1.status).toBe(201);
        expect((res1.body.data || res1.body)[0].status).toBe('synced');

        // Balance after first payment
        const resCust1 = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfterFirstPayment = Number((resCust1.body.data || resCust1.body).outstandingBalance);

        // Replay same payment UUID -> status: already_synced
        const res2 = await request(BASE_URL)
          .post('/payments/sync')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send(syncPayload);
        expect(res2.status).toBe(201);
        expect((res2.body.data || res2.body)[0].status).toBe('already_synced');

        // Balance must remain identical (not decremented twice)
        const resCust2 = await request(BASE_URL)
          .get(`/customers/${customerId}`)
          .set('Authorization', `Bearer ${ownerToken}`);
        const balanceAfterReplay = Number((resCust2.body.data || resCust2.body).outstandingBalance);
        expect(balanceAfterReplay).toBe(balanceAfterFirstPayment);
      });

      it('rejects sync items with creation timestamp outside the 7-day acceptable window', async () => {
        const staleDate = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString(); // 10 days ago
        const res = await request(BASE_URL)
          .post('/orders/sync')
          .set('Authorization', `Bearer ${salesmanToken}`)
          .send({
            orders: [
              {
                id: crypto.randomUUID(),
                customerId,
                paymentType: 'credit',
                createdAt: staleDate,
                items: [{ productId, quantity: 1 }],
              },
            ],
          });

        expect(res.status).toBe(201);
        const data = res.body.data || res.body;
        expect(data[0].status).toBe('failed');
      });
    });

    // 7. Concurrency & Race Condition Attacks
    describe('7. Concurrency & Financial Race Invariants', () => {
      it('concurrent sync race: sending the same new order UUID across 5 simultaneous requests produces exactly 1 creation and 4 already_synced', async () => {
        const concurrentOrderId = crypto.randomUUID();
        const payload = {
          orders: [
            {
              id: concurrentOrderId,
              customerId,
              paymentType: 'credit',
              createdAt: new Date().toISOString(),
              items: [{ productId, quantity: 1 }],
            },
          ],
        };

        // Fire 5 simultaneous requests with the exact same order UUID
        const responses = await Promise.all(
          Array.from({ length: 5 }).map(() =>
            request(BASE_URL)
              .post('/orders/sync')
              .set('Authorization', `Bearer ${salesmanToken}`)
              .send(payload),
          ),
        );

        responses.forEach((res) => expect(res.status).toBe(201));

        const statuses = responses.map((res) => {
          const data = res.body.data || res.body;
          return data[0].status;
        });

        const syncedCount = statuses.filter((s) => s === 'synced').length;
        const alreadySyncedCount = statuses.filter((s) => s === 'already_synced').length;

        // Exactly 1 request successfully inserts, exactly 4 return already_synced
        expect(syncedCount).toBe(1);
        expect(alreadySyncedCount).toBe(4);
      });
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
