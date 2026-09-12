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
