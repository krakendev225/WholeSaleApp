import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import * as request from 'supertest';
import { JwtService } from '@nestjs/jwt';
import { PrismaClient, OrgRole, PaymentType } from '@prisma/client';
import * as crypto from 'crypto';
import { AppModule } from '../src/app.module';

const uuidv4 = () => crypto.randomUUID();

describe('API Boundary & Tenant Attack Test Suite (HTTP E2E)', () => {
  let app: INestApplication;
  let jwtService: JwtService;
  let migratorPrisma: PrismaClient;

  const migratorDbUrl =
    process.env.MIGRATION_DATABASE_URL ||
    'postgresql://wholesalehub_migrator:migrator_secure_password@localhost:5432/wholesalehub?schema=public';

  const jwtSecret =
    process.env.JWT_SECRET ||
    'wholesalehub_jwt_super_secret_access_key_change_in_prod_2026';

  beforeAll(async () => {
    migratorPrisma = new PrismaClient({
      datasources: { db: { url: migratorDbUrl } },
    });

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    app.setGlobalPrefix('api/v1', { exclude: ['health'] });
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
      }),
    );

    await app.init();
    jwtService = moduleFixture.get<JwtService>(JwtService);
  });

  afterAll(async () => {
    await app.close();
    await migratorPrisma.$disconnect();
  });

  function makeToken(payload: {
    userId: string;
    phone: string;
    orgId: string;
    membershipId: string;
    role: 'owner' | 'salesman';
  }) {
    return jwtService.sign(
      {
        sub: payload.userId,
        phone: payload.phone,
        orgId: payload.orgId,
        membershipId: payload.membershipId,
        role: payload.role,
      },
      { secret: jwtSecret, expiresIn: '1h' },
    );
  }

  it('Attack 1 (Test 7): Org A JWT attempts HTTP POST /api/v1/orders/sync with Org B product -> Rejected', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();
    const productBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productBId}::uuid, ${orgBId}::uuid, 'PROD-B', 'Product B', 500, 10);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const poisonedOrderId = uuidv4();
    const response = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        orders: [
          {
            id: poisonedOrderId,
            customerId: customerAId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productBId, quantity: 1 }],
          },
        ],
      });

    expect(response.status).toBe(201);
    expect(response.body[0].status).toBe('failed');
    expect(response.body[0].error).toContain(`Product ${productBId} not found`);

    const orderCount = await migratorPrisma.order.count({ where: { id: poisonedOrderId } });
    expect(orderCount).toBe(0);
  });

  it('Attack 2 (Test 8): Org A JWT attempts HTTP POST /api/v1/orders/sync with Org B customer -> Rejected', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerBId = uuidv4();
    const productAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product A', 500, 10);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const poisonedOrderId = uuidv4();
    const response = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        orders: [
          {
            id: poisonedOrderId,
            customerId: customerBId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productAId, quantity: 1 }],
          },
        ],
      });

    expect(response.status).toBe(201);
    expect(response.body[0].status).toBe('failed');
    expect(response.body[0].error).toContain(`Customer ${customerBId} not found`);

    const orderCount = await migratorPrisma.order.count({ where: { id: poisonedOrderId } });
    expect(orderCount).toBe(0);
  });

  it('Attack 3 (Test 9): Org A JWT attempts HTTP POST /api/v1/payments/sync on Org B customer -> Rejected', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 20000);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const poisonedPaymentId = uuidv4();
    const response = await request(app.getHttpServer())
      .post('/api/v1/payments/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        payments: [
          {
            id: poisonedPaymentId,
            customerId: customerBId,
            amount: 5000,
            method: 'cash',
            createdAt: new Date().toISOString(),
          },
        ],
      });

    expect(response.status).toBe(201);
    expect(response.body[0].status).toBe('failed');
    expect(response.body[0].error).toContain(`Customer ${customerBId} not found`);

    const customerB = await migratorPrisma.customer.findUniqueOrThrow({ where: { id: customerBId } });
    expect(customerB.outstandingBalance.toFixed(2)).toBe('20000.00');

    const paymentCount = await migratorPrisma.payment.count({ where: { id: poisonedPaymentId } });
    expect(paymentCount).toBe(0);
  });

  it('Attack 4 (Test 10): Resilient batch sync isolation — valid orders succeed, poisoned order fails safely without data cross-contamination', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();
    const productAId = uuidv4();
    const productBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product A', 100, 50),
      (${productBId}::uuid, ${orgBId}::uuid, 'PROD-B', 'Product B', 100, 50);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const order1Id = uuidv4();
    const order2Id = uuidv4();
    const order3PoisonedId = uuidv4();

    const response = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        orders: [
          {
            id: order1Id,
            customerId: customerAId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productAId, quantity: 2 }],
          },
          {
            id: order2Id,
            customerId: customerAId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productAId, quantity: 3 }],
          },
          {
            id: order3PoisonedId,
            customerId: customerAId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productBId, quantity: 1 }], // Foreign product from Org B
          },
        ],
      });

    expect(response.status).toBe(201);
    expect(response.body).toHaveLength(3);
    expect(response.body[0].status).toBe('synced');
    expect(response.body[1].status).toBe('synced');
    expect(response.body[2].status).toBe('failed');
    expect(response.body[2].error).toContain(`Product ${productBId} not found`);

    const saved1 = await migratorPrisma.order.findUnique({ where: { id: order1Id } });
    const saved2 = await migratorPrisma.order.findUnique({ where: { id: order2Id } });
    const poison = await migratorPrisma.order.findUnique({ where: { id: order3PoisonedId } });

    expect(saved1?.organizationId).toBe(orgAId);
    expect(saved2?.organizationId).toBe(orgAId);
    expect(poison).toBeNull();
  });

  it('Attack 5 (Test 11): Actual HTTP GET /api/v1/customers/:id of Org B returns 404', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 0);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const res = await request(app.getHttpServer())
      .get(`/api/v1/customers/${customerBId}`)
      .set('Authorization', `Bearer ${tokenA}`);

    expect(res.status).toBe(404);
    expect(res.body.message).toContain('Customer not found');

    const customerB = await migratorPrisma.customer.findUnique({ where: { id: customerBId } });
    expect(customerB).not.toBeNull();
    expect(customerB?.name).toBe('Customer B');
  });

  it('Attack 6 (Test 12): Body parameter "organizationId" is rejected by strict ValidationPipe (forbidNonWhitelisted)', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();
    const productAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance, assigned_salesman_id) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0, ${memberAId}::uuid);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product A', 500, 10);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const res = await request(app.getHttpServer())
      .post('/api/v1/orders')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        organizationId: orgBId,
        customerId: customerAId,
        paymentType: 'cash',
        items: [{ productId: productAId, quantity: 1 }],
      });

    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body.message)).toContain('property organizationId should not exist');
  });

  it('Attack 7 (Test 13): Negative quantity in order item is strictly rejected', async () => {
    const orgAId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();
    const productAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance, assigned_salesman_id) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0, ${memberAId}::uuid);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product A', 500, 10);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const res = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        orders: [
          {
            id: uuidv4(),
            customerId: customerAId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productAId, quantity: -5 }],
          },
        ],
      });

    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body.message)).toContain('quantity must not be less than 1');
  });

  it('Attack 8 (Test 14): Negative payment amount is strictly rejected and balance unchanged', async () => {
    const orgAId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 10000);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const res = await request(app.getHttpServer())
      .post('/api/v1/payments/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        payments: [
          {
            id: uuidv4(),
            customerId: customerAId,
            amount: -5000,
            method: 'cash',
            createdAt: new Date().toISOString(),
          },
        ],
      });

    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body.message)).toContain('amount must not be less than 0.01');

    const customerA = await migratorPrisma.customer.findUniqueOrThrow({ where: { id: customerAId } });
    expect(customerA.outstandingBalance.toFixed(2)).toBe('10000.00');
  });

  it('Attack 9 (Test 15): Duplicate order sync idempotency — exactly 1 order and 1 ledger entry created', async () => {
    const orgAId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();
    const productAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product A', 1000, 50);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const clientOrderId = uuidv4();
    const orderPayload = {
      orders: [
        {
          id: clientOrderId,
          customerId: customerAId,
          paymentType: 'credit',
          createdAt: new Date().toISOString(),
          items: [{ productId: productAId, quantity: 2 }],
        },
      ],
    };

    // First sync
    const res1 = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send(orderPayload);

    expect(res1.status).toBe(201);
    expect(res1.body[0].status).toBe('synced');

    // Second sync (simulating network retry or duplicate tap)
    const res2 = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send(orderPayload);

    expect(res2.status).toBe(201);
    expect(res2.body[0].status).toBe('already_synced');

    const ordersCount = await migratorPrisma.order.count({ where: { id: clientOrderId } });
    const ledgerCount = await migratorPrisma.ledgerEntry.count({ where: { relatedOrderId: clientOrderId } });
    const customer = await migratorPrisma.customer.findUniqueOrThrow({ where: { id: customerAId } });

    expect(ordersCount).toBe(1);
    expect(ledgerCount).toBe(1);
    expect(customer.outstandingBalance.toFixed(2)).toBe('2000.00');
  });

  it('Attack 10 (Test 16): Cross-tenant ID collision is safely rejected without exposing or overwriting Org B order', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const userAId = uuidv4();
    const memberAId = uuidv4();
    const customerAId = uuidv4();
    const customerBId = uuidv4();
    const productAId = uuidv4();
    const existingOrderBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'OA' + orgAId.slice(0, 6).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'OB' + orgBId.slice(0, 6).toUpperCase()});

      INSERT INTO users (id, phone, full_name, password_hash) VALUES
      (${userAId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Salesman A', 'hash');

      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES
      (${memberAId}::uuid, ${orgAId}::uuid, ${userAId}::uuid, 'salesman'::"OrgRole");

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0),
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product A', 100, 50);

      -- Org B already owns an order with existingOrderBId
      INSERT INTO orders (id, organization_id, customer_id, salesman_id, status, payment_type, total_amount) VALUES
      (${existingOrderBId}::uuid, ${orgBId}::uuid, ${customerBId}::uuid, ${memberAId}::uuid, 'pending'::"OrderStatus", 'cash'::"PaymentType", 999);
    `;

    const tokenA = makeToken({
      userId: userAId,
      phone: '03001112233',
      orgId: orgAId,
      membershipId: memberAId,
      role: 'salesman',
    });

    const res = await request(app.getHttpServer())
      .post('/api/v1/orders/sync')
      .set('Authorization', `Bearer ${tokenA}`)
      .send({
        orders: [
          {
            id: existingOrderBId,
            customerId: customerAId,
            paymentType: 'cash',
            createdAt: new Date().toISOString(),
            items: [{ productId: productAId, quantity: 1 }],
          },
        ],
      });

    expect(res.status).toBe(201);
    expect(res.body[0].status).toBe('failed');
    expect(res.body[0].error).toContain('Order ID collision');

    const orderB = await migratorPrisma.order.findUniqueOrThrow({ where: { id: existingOrderBId } });
    expect(orderB.organizationId).toBe(orgBId);
    expect(orderB.totalAmount.toFixed(2)).toBe('999.00');
  });
});
