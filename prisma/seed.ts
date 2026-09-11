import { PrismaClient, OrgRole } from '@prisma/client';
import * as bcrypt from 'bcrypt';
import * as crypto from 'crypto';

// Explicitly connect using MIGRATION_DATABASE_URL for seeding
const migrationUrl = process.env.MIGRATION_DATABASE_URL;

if (!migrationUrl) {
  throw new Error(
    'MIGRATION_DATABASE_URL must be explicitly set to run seed.ts — refusing to fall back to DATABASE_URL (the app role), which lacks the privileges seeding may require.',
  );
}

const prisma = new PrismaClient({
  datasources: {
    db: {
      url: migrationUrl,
    },
  },
});

async function main() {
  console.log('Seeding initial pilot organization and test users...');

  // 1. Organization has no RLS policy scoped to itself (it IS the tenant root),
  // so this insert executes cleanly outside tenant context.
  const org = await prisma.organization.create({
    data: {
      id: crypto.randomUUID(),
      name: 'Khan Wholesale Traders',
      slug: 'khan-wholesale-traders',
      joinCode: 'KHAN2026',
      plan: 'pro',
    },
  });

  console.log(`Created organization: ${org.name} (${org.id})`);

  // 2. Wrap all org-scoped data inside an interactive transaction with SET LOCAL tenant context
  // Third argument 'true' ensures set_config is strictly local to this held transaction.
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(
      `SELECT set_config('app.current_org_id', $1, true)`,
      org.id,
    );

    const passwordHash = await bcrypt.hash('password123', 10);

    // Global users table (outside RLS, but safe inside tx)
    const ownerUser = await tx.user.create({
      data: {
        id: crypto.randomUUID(),
        phone: '03005551234',
        fullName: 'Ahmed Khan (Owner)',
        email: 'ahmed@khanwholesale.com',
        passwordHash,
      },
    });

    const salesmanUser = await tx.user.create({
      data: {
        id: crypto.randomUUID(),
        phone: '03018884433',
        fullName: 'Ali Khan (Salesman)',
        email: 'ali@khanwholesale.com',
        passwordHash,
      },
    });

    // Memberships
    await tx.organizationMembership.create({
      data: {
        id: crypto.randomUUID(),
        organizationId: org.id,
        userId: ownerUser.id,
        role: OrgRole.owner,
      },
    });

    const salesmanMembership = await tx.organizationMembership.create({
      data: {
        id: crypto.randomUUID(),
        organizationId: org.id,
        userId: salesmanUser.id,
        role: OrgRole.salesman,
        area: 'I-10, I-9, Rawalpindi West',
        monthlyTarget: 600000,
      },
    });

    // Products (org-scoped, protected by FORCE RLS)
    const products = [
      { sku: 'COKE-15L', name: 'Coca-Cola 1.5L (Box of 6)', category: 'Beverages', unitPrice: 1150, stockQuantity: 80, reorderLevel: 20 },
      { sku: 'PEPSI-15L', name: 'Pepsi 1.5L (Box of 6)', category: 'Beverages', unitPrice: 1120, stockQuantity: 65, reorderLevel: 20 },
      { sku: 'SURF-EX-1KG', name: 'Surf Excel 1kg Pouch (Carton of 12)', category: 'Detergents', unitPrice: 7450, stockQuantity: 40, reorderLevel: 10 },
      { sku: 'TAPAL-DAN-400G', name: 'Tapal Danedar 400g (Carton of 24)', category: 'Tea & Coffee', unitPrice: 14200, stockQuantity: 25, reorderLevel: 8 },
      { sku: 'SHAN-BIRYANI', name: 'Shan Biryani Masala 50g (Pack of 12)', category: 'Spices', unitPrice: 1380, stockQuantity: 120, reorderLevel: 30 },
    ];

    for (const p of products) {
      await tx.product.create({
        data: {
          id: crypto.randomUUID(),
          organizationId: org.id,
          sku: p.sku,
          name: p.name,
          category: p.category,
          unitPrice: p.unitPrice,
          stockQuantity: p.stockQuantity,
          reorderLevel: p.reorderLevel,
        },
      });
    }

    // Customers (org-scoped, protected by FORCE RLS)
    await tx.customer.create({
      data: {
        id: crypto.randomUUID(),
        organizationId: org.id,
        name: 'Ahmed General Store',
        phone: '03001112233',
        address: 'Main Commercial Market, I-10/4, Islamabad',
        creditLimit: 75000,
        outstandingBalance: 0,
        assignedSalesmanId: salesmanMembership.id,
      },
    });

    await tx.customer.create({
      data: {
        id: crypto.randomUUID(),
        organizationId: org.id,
        name: 'Al-Madina Cash & Carry',
        phone: '03023334455',
        address: 'Shop 14, Raja Bazaar, Rawalpindi',
        creditLimit: 120000,
        outstandingBalance: 0,
        assignedSalesmanId: salesmanMembership.id,
      },
    });
  });

  console.log('✅ Seed completed successfully under active tenant context!');
  console.log('Organization Slug:', org.slug);
  console.log('Owner Credentials: Phone: 03005551234 | Password: password123');
  console.log('Salesman Credentials: Phone: 03018884433 | Password: password123');
}

main()
  .catch((e) => {
    console.error('❌ Seeding failed:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
