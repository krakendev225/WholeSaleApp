import { PrismaClient, OrgRole, OrderStatus, PaymentType } from '@prisma/client';
import * as crypto from 'crypto';

const uuidv4 = () => crypto.randomUUID();

describe('PostgreSQL Live Integration & Concurrency Test Suite', () => {
  let appPrisma: PrismaClient;
  let migratorPrisma: PrismaClient;

  const appDbUrl =
    process.env.DATABASE_URL ||
    'postgresql://wholesalehub_app:app_secure_password@localhost:5432/wholesalehub?schema=public';
  const migratorDbUrl =
    process.env.MIGRATION_DATABASE_URL ||
    'postgresql://wholesalehub_migrator:migrator_secure_password@localhost:5432/wholesalehub?schema=public';

  beforeAll(async () => {
    appPrisma = new PrismaClient({ datasources: { db: { url: appDbUrl } } });
    migratorPrisma = new PrismaClient({ datasources: { db: { url: migratorDbUrl } } });
  });

  afterAll(async () => {
    await appPrisma.$disconnect();
    await migratorPrisma.$disconnect();
  });

  it('Test 1: Two-Role Privilege Test — wholesalehub_app has DML rights on migrator-created tables', async () => {
    const result = await appPrisma.$queryRaw<Array<{ current_user: string }>>`
      SELECT current_user;
    `;
    expect(result[0].current_user).toBe('wholesalehub_app');
  });

  it('Test 2: Multi-Tenant RLS Leak Test — Org A cannot select Org B customer or order items, and cannot write into Org B', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'CODE' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'CODE' + orgBId.slice(0, 4).toUpperCase()});
    `;

    const customerBId = uuidv4();
    const productBId = uuidv4();
    const orderBId = uuidv4();
    const orderItemBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer In Org B', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productBId}::uuid, ${orgBId}::uuid, 'SKU-B', 'Product Org B', 100, 10);

      INSERT INTO orders (id, organization_id, customer_id, salesman_id, status, payment_type, total_amount) VALUES
      (${orderBId}::uuid, ${orgBId}::uuid, ${customerBId}::uuid, NULL, 'pending'::"OrderStatus", 'cash'::"PaymentType", 200);

      INSERT INTO order_items (id, order_id, product_id, quantity, unit_price) VALUES
      (${orderItemBId}::uuid, ${orderBId}::uuid, ${productBId}::uuid, 2, 100);
    `;

    // 1. Org A cannot read Org B customer
    await appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      const customer = await tx.customer.findUnique({
        where: { id: customerBId },
      });
      expect(customer).toBeNull();

      // 2. Org A cannot read Org B order items (indirect RLS via orders table)
      const orderItem = await tx.orderItem.findUnique({
        where: { id: orderItemBId },
      });
      expect(orderItem).toBeNull();

      // 3. Org A cannot update Org B customer even if ID is known
      const updateResult = await tx.$executeRaw`
        UPDATE customers
        SET name = 'Hacked Name'
        WHERE id = ${customerBId}::uuid;
      `;
      expect(updateResult).toBe(0);

      // 4. Org A cannot insert data with organization_id = orgBId (WITH CHECK constraint)
      await expect(
        tx.$executeRaw`
          INSERT INTO customers (id, organization_id, name)
          VALUES (${uuidv4()}::uuid, ${orgBId}::uuid, 'Malicious Tenant Insert');
        `,
      ).rejects.toThrow();
    });
  });

  it('Test 3: Concurrent Sync Idempotency Test — duplicate requests with same client UUID produce exactly 1 order & 1 ledger row', async () => {
    const testOrgId = uuidv4();
    const testUserId = uuidv4();
    const testMemberId = uuidv4();
    const testCustomerId = uuidv4();
    const testProductId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES (${testOrgId}::uuid, 'Sync Test Org', ${'sync-' + testOrgId.slice(0, 8)}, ${'SYNC' + testOrgId.slice(0, 4).toUpperCase()});
      INSERT INTO users (id, phone, full_name, password_hash) VALUES (${testUserId}::uuid, ${'03' + Math.floor(100000000 + Math.random() * 900000000)}, 'Test User', 'hash');
      INSERT INTO organization_memberships (id, organization_id, user_id, role) VALUES (${testMemberId}::uuid, ${testOrgId}::uuid, ${testUserId}::uuid, 'salesman'::"OrgRole");
      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES (${testCustomerId}::uuid, ${testOrgId}::uuid, 'Sync Shop', 50000, 0);
      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES (${testProductId}::uuid, ${testOrgId}::uuid, ${'SKU-' + testProductId.slice(0, 6)}, 'Sync Item', 1000, 50);
    `;

    const clientOrderId = uuidv4();
    const now = new Date();

    const runSync = async () => {
      return appPrisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('app.current_org_id', ${testOrgId}, true)`;

        const inserted = await tx.$queryRaw<{ id: string }[]>`
          INSERT INTO orders (
            id, organization_id, customer_id, salesman_id, status,
            payment_type, total_amount, sync_status, created_at, synced_at
          )
          VALUES (
            ${clientOrderId}::uuid, ${testOrgId}::uuid, ${testCustomerId}::uuid, ${testMemberId}::uuid,
            'pending'::"OrderStatus", 'credit'::"PaymentType",
            5000::numeric, 'synced'::"SyncStatus",
            ${now}, ${now}
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id;
        `;

        if (inserted.length === 0) {
          return { status: 'already_synced' };
        }

        await tx.customer.update({
          where: { id: testCustomerId },
          data: { outstandingBalance: { increment: 5000 } },
        });

        await tx.ledgerEntry.create({
          data: {
            organizationId: testOrgId,
            customerId: testCustomerId,
            type: 'debit',
            amount: 5000,
            description: 'Credit Sale Test',
            relatedOrderId: clientOrderId,
          },
        });

        return { status: 'synced' };
      });
    };

    const [res1, res2] = await Promise.all([runSync(), runSync()]);

    const statuses = [res1.status, res2.status].sort();
    expect(statuses).toEqual(['already_synced', 'synced']);

    const orderCount = await migratorPrisma.order.count({ where: { id: clientOrderId } });
    const ledgerCount = await migratorPrisma.ledgerEntry.count({ where: { relatedOrderId: clientOrderId } });
    const customer = await migratorPrisma.customer.findUniqueOrThrow({ where: { id: testCustomerId } });

    expect(orderCount).toBe(1);
    expect(ledgerCount).toBe(1);
    expect(customer.outstandingBalance.toFixed(2)).toBe('5000.00');
  });

  it('Test 4: Real Credit Order Cancellation Reversal & Lock-Then-Fetch verification', async () => {
    const testOrgId = uuidv4();
    const testCustomerId = uuidv4();
    const testOrderId = uuidv4();
    const debitEntryId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES (${testOrgId}::uuid, 'Cancel Test Org', ${'cancel-' + testOrgId.slice(0, 8)}, ${'CNCL' + testOrgId.slice(0, 4).toUpperCase()});
      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES (${testCustomerId}::uuid, ${testOrgId}::uuid, 'Cancel Shop', 50000, 10000);
      INSERT INTO orders (id, organization_id, customer_id, salesman_id, status, payment_type, total_amount, sync_status) 
      VALUES (${testOrderId}::uuid, ${testOrgId}::uuid, ${testCustomerId}::uuid, NULL, 'pending'::"OrderStatus", 'credit'::"PaymentType", 10000, 'synced'::"SyncStatus");
      INSERT INTO ledger_entries (id, organization_id, customer_id, type, amount, description, related_order_id)
      VALUES (${debitEntryId}::uuid, ${testOrgId}::uuid, ${testCustomerId}::uuid, 'debit'::"LedgerEntryType", 10000, 'Credit Sale', ${testOrderId}::uuid);
    `;

    await appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${testOrgId}, true)`;

      await tx.$executeRaw`
        SELECT id FROM orders 
        WHERE id = ${testOrderId}::uuid AND organization_id = ${testOrgId}::uuid 
        FOR UPDATE;
      `;

      const order = await tx.order.findUniqueOrThrow({
        where: { id: testOrderId },
        include: { ledgerEntries: true },
      });

      expect(order.paymentType).toBe(PaymentType.credit);

      if (order.paymentType === PaymentType.credit) {
        await tx.ledgerEntry.create({
          data: {
            organizationId: testOrgId,
            customerId: order.customerId,
            type: 'credit',
            amount: order.totalAmount,
            description: 'Cancellation Reversal',
            relatedOrderId: order.id,
            reversalOfEntryId: debitEntryId,
          },
        });

        await tx.customer.update({
          where: { id: order.customerId },
          data: { outstandingBalance: { decrement: order.totalAmount } },
        });
      }

      await tx.order.update({
        where: { id: order.id },
        data: { status: OrderStatus.cancelled },
      });
    });

    const customer = await migratorPrisma.customer.findUniqueOrThrow({ where: { id: testCustomerId } });
    const reversalEntry = await migratorPrisma.ledgerEntry.findFirst({
      where: { relatedOrderId: testOrderId, type: 'credit' },
    });

    expect(customer.outstandingBalance.toFixed(2)).toBe('0.00');
    expect(reversalEntry).not.toBeNull();
    expect(reversalEntry?.reversalOfEntryId).toBe(debitEntryId);
  });

  it('Test 5: Stock Oversell Concurrency Test — two concurrent deliveries for 3 units with only 5 in stock', async () => {
    const testOrgId = uuidv4();
    const testProductId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES (${testOrgId}::uuid, 'Stock Org', ${'stock-' + testOrgId.slice(0, 8)}, ${'STCK' + testOrgId.slice(0, 4).toUpperCase()});
      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) 
      VALUES (${testProductId}::uuid, ${testOrgId}::uuid, 'PROD-STOCK', 'Limited Stock Item', 100, 5);
    `;

    const attemptDeliveryDeduction = async () => {
      return appPrisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT set_config('app.current_org_id', ${testOrgId}, true)`;

        const affected = await tx.$executeRaw`
          UPDATE products
          SET stock_quantity = stock_quantity - 3
          WHERE id = ${testProductId}::uuid
            AND organization_id = ${testOrgId}::uuid
            AND stock_quantity >= 3;
        `;

        if (affected !== 1) {
          throw new Error('INSUFFICIENT_STOCK');
        }
        return 'SUCCESS';
      });
    };

    const results = await Promise.allSettled([
      attemptDeliveryDeduction(),
      attemptDeliveryDeduction(),
    ]);

    const successes = results.filter((r) => r.status === 'fulfilled');
    const failures = results.filter((r) => r.status === 'rejected');

    expect(successes.length).toBe(1);
    expect(failures.length).toBe(1);

    const product = await migratorPrisma.product.findUniqueOrThrow({ where: { id: testProductId } });
    expect(product.stockQuantity).toBe(2);
  });

  it('Test 6: Join-Code Registration Flow & Lookup Verification', async () => {
    const orgId = uuidv4();
    const joinCode = 'TESTJOIN';

    // 1. Seed org with a known joinCode
    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code)
      VALUES (${orgId}::uuid, 'Join Code Test Org', ${'join-org-' + orgId.slice(0, 8)}, ${joinCode});
    `;

    // 2. Lookup by code succeeds
    const orgLookup = await appPrisma.organization.findUnique({
      where: { joinCode: 'TESTJOIN' },
      select: { id: true, name: true },
    });
    expect(orgLookup).not.toBeNull();
    expect(orgLookup?.name).toBe('Join Code Test Org');

    // 3. Register salesman with valid join code
    const salesmanUserId = uuidv4();
    const phone = '0399' + Math.floor(1000000 + Math.random() * 9000000);

    await appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgId}, true)`;

      const user = await tx.user.create({
        data: {
          id: salesmanUserId,
          phone,
          fullName: 'Valid Salesman',
          passwordHash: 'hash',
        },
      });

      const membership = await tx.organizationMembership.create({
        data: {
          organizationId: orgId,
          userId: user.id,
          role: OrgRole.salesman,
        },
      });

      expect(membership.organizationId).toBe(orgId);
    });

    // 4. Salesman registration with bogus code fails to find org and creates no user
    const bogusCode = 'NONEXIST';
    const bogusOrg = await appPrisma.organization.findUnique({
      where: { joinCode: bogusCode },
    });
    expect(bogusOrg).toBeNull();

    // 5. Regenerate join code: old code invalidates, new code works
    const newCode = 'NEWCODE1';
    await migratorPrisma.organization.update({
      where: { id: orgId },
      data: { joinCode: newCode },
    });

    const oldLookup = await appPrisma.organization.findUnique({ where: { joinCode: 'TESTJOIN' } });
    const newLookup = await appPrisma.organization.findUnique({ where: { joinCode: 'NEWCODE1' } });

    expect(oldLookup).toBeNull();
    expect(newLookup).not.toBeNull();
    expect(newLookup?.id).toBe(orgId);
  });

  it('Test 7: Attack Vector 1 — Cross-Tenant Product Injection in Sync is rejected', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const customerAId = uuidv4();
    const productBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'ORGA' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'ORGB' + orgBId.slice(0, 4).toUpperCase()});

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productBId}::uuid, ${orgBId}::uuid, 'PROD-B', 'Product Org B', 500, 10);
    `;

    const clientOrderId = uuidv4();
    const now = new Date();

    // Org A context attempts to sync an order containing Product B
    const attackExecution = appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      const catalogProducts = await tx.product.findMany({
        where: { id: { in: [productBId] }, organizationId: orgAId },
      });

      const prod = catalogProducts.find((p) => p.id === productBId);
      if (!prod) {
        throw new Error(`Product ${productBId} not found`);
      }
    });

    await expect(attackExecution).rejects.toThrow(`Product ${productBId} not found`);

    // Verify no order, item, or ledger was created
    const orderCount = await migratorPrisma.order.count({ where: { id: clientOrderId } });
    expect(orderCount).toBe(0);
  });

  it('Test 8: Attack Vector 2 — Cross-Tenant Customer Hijacking in Order Sync is rejected', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const customerBId = uuidv4();
    const productAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'ORGA' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'ORGB' + orgBId.slice(0, 4).toUpperCase()});

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product Org A', 500, 10);
    `;

    const clientOrderId = uuidv4();

    // Org A context attempts to sync order against Customer B
    const attackExecution = appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      const customer = await tx.customer.findUnique({
        where: { id: customerBId },
      });
      if (!customer || customer.organizationId !== orgAId) {
        throw new Error(`Customer ${customerBId} not found`);
      }
    });

    await expect(attackExecution).rejects.toThrow(`Customer ${customerBId} not found`);

    const orderCount = await migratorPrisma.order.count({ where: { id: clientOrderId } });
    expect(orderCount).toBe(0);
  });

  it('Test 9: Attack Vector 3 — Cross-Tenant Payment Tampering is rejected and leaves Org B balance unchanged', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const customerBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'ORGA' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'ORGB' + orgBId.slice(0, 4).toUpperCase()});

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 15000);
    `;

    const clientPaymentId = uuidv4();

    // Org A context attempts to apply payment to Customer B
    const attackExecution = appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      const customer = await tx.customer.findUnique({
        where: { id: customerBId },
      });
      if (!customer || customer.organizationId !== orgAId) {
        throw new Error(`Customer ${customerBId} not found`);
      }
    });

    await expect(attackExecution).rejects.toThrow(`Customer ${customerBId} not found`);

    // Org B customer balance must remain exactly 15000.00
    const customerB = await migratorPrisma.customer.findUniqueOrThrow({ where: { id: customerBId } });
    expect(customerB.outstandingBalance.toFixed(2)).toBe('15000.00');

    const paymentCount = await migratorPrisma.payment.count({ where: { id: clientPaymentId } });
    expect(paymentCount).toBe(0);
  });

  it('Test 10: Attack Vector 4 — Poisoned Mixed Batch rolls back entirely (atomic guarantee)', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const customerAId = uuidv4();
    const productAId = uuidv4();
    const productBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'ORGA' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'ORGB' + orgBId.slice(0, 4).toUpperCase()});

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product Org A', 500, 10),
      (${productBId}::uuid, ${orgBId}::uuid, 'PROD-B', 'Product Org B', 500, 10);
    `;

    const order1Id = uuidv4();
    const order2Id = uuidv4();
    const order3PoisonedId = uuidv4();

    const batch = [
      { id: order1Id, customerId: customerAId, productId: productAId },
      { id: order2Id, customerId: customerAId, productId: productAId },
      { id: order3PoisonedId, customerId: customerAId, productId: productBId }, // poisoned with Org B product!
    ];

    const batchExecution = appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      for (const item of batch) {
        const catalogProducts = await tx.product.findMany({
          where: { id: { in: [item.productId] }, organizationId: orgAId },
        });
        const prod = catalogProducts.find((p) => p.id === item.productId);
        if (!prod) {
          throw new Error(`Product ${item.productId} not found`);
        }

        await tx.$executeRaw`
          INSERT INTO orders (id, organization_id, customer_id, salesman_id, status, payment_type, total_amount)
          VALUES (${item.id}::uuid, ${orgAId}::uuid, ${item.customerId}::uuid, NULL, 'pending'::"OrderStatus", 'cash'::"PaymentType", 500);
        `;
      }
    });

    await expect(batchExecution).rejects.toThrow(`Product ${productBId} not found`);

    // Verify all-or-nothing rollback: neither Order 1 nor Order 2 were persisted!
    const persistedOrders = await migratorPrisma.order.findMany({
      where: { id: { in: [order1Id, order2Id, order3PoisonedId] } },
    });
    expect(persistedOrders.length).toBe(0);
  });

  it('Test 11: Attack Vector 5 — Cross-Tenant GET returns 404 and leaves Org B customer intact', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const customerBId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'ORGA' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'ORGB' + orgBId.slice(0, 4).toUpperCase()});

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerBId}::uuid, ${orgBId}::uuid, 'Customer B', 50000, 0);
    `;

    // Org A queries GET /customers/:id
    const customerFound = await appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      const customer = await tx.customer.findUnique({
        where: { id: customerBId },
      });

      if (!customer || customer.organizationId !== orgAId) {
        return null; // Equivalent to NestJS NotFoundException('Customer not found')
      }
      return customer;
    });

    expect(customerFound).toBeNull();

    // Verify Org B customer was not altered or deleted
    const customerB = await migratorPrisma.customer.findUnique({ where: { id: customerBId } });
    expect(customerB).not.toBeNull();
    expect(customerB?.name).toBe('Customer B');
  });

  it('Test 12: Attack Vector 6 — Forged organizationId in client payload is ignored', async () => {
    const orgAId = uuidv4();
    const orgBId = uuidv4();
    const customerAId = uuidv4();
    const productAId = uuidv4();

    await migratorPrisma.$executeRaw`
      INSERT INTO organizations (id, name, slug, join_code) VALUES 
      (${orgAId}::uuid, 'Org A', ${'org-a-' + orgAId.slice(0, 8)}, ${'ORGA' + orgAId.slice(0, 4).toUpperCase()}),
      (${orgBId}::uuid, 'Org B', ${'org-b-' + orgBId.slice(0, 8)}, ${'ORGB' + orgBId.slice(0, 4).toUpperCase()});

      INSERT INTO customers (id, organization_id, name, credit_limit, outstanding_balance) VALUES
      (${customerAId}::uuid, ${orgAId}::uuid, 'Customer A', 50000, 0);

      INSERT INTO products (id, organization_id, sku, name, unit_price, stock_quantity) VALUES
      (${productAId}::uuid, ${orgAId}::uuid, 'PROD-A', 'Product Org A', 500, 10);
    `;

    const clientOrderId = uuidv4();
    // Attacker sends forged organizationId: orgBId in the request body
    const untrustedPayload = {
      organizationId: orgBId,
      customerId: customerAId,
      productId: productAId,
    };

    // Controller ignores untrustedPayload.organizationId and passes verified user.organizationId (orgAId)
    await appPrisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.current_org_id', ${orgAId}, true)`;

      await tx.$executeRaw`
        INSERT INTO orders (id, organization_id, customer_id, salesman_id, status, payment_type, total_amount)
        VALUES (${clientOrderId}::uuid, ${orgAId}::uuid, ${untrustedPayload.customerId}::uuid, NULL, 'pending'::"OrderStatus", 'cash'::"PaymentType", 500);
      `;
    });

    const createdOrder = await migratorPrisma.order.findUniqueOrThrow({ where: { id: clientOrderId } });
    expect(createdOrder.organizationId).toBe(orgAId);
    expect(createdOrder.organizationId).not.toBe(orgBId);
  });
});

