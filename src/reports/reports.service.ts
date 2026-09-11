import { Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';

@Injectable()
export class ReportsService {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async getDashboardSummary(orgId: string) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const todayStart = new Date();
      todayStart.setHours(0, 0, 0, 0);

      // Today's total sales
      const todayOrders = await tx.order.findMany({
        where: {
          organizationId: orgId,
          createdAt: { gte: todayStart },
          status: { not: 'cancelled' },
        },
        select: { totalAmount: true },
      });
      const todaySales = todayOrders.reduce(
        (sum, o) => sum.add(o.totalAmount),
        new Prisma.Decimal(0),
      );

      // Today's collections
      const todayPayments = await tx.payment.findMany({
        where: {
          organizationId: orgId,
          createdAt: { gte: todayStart },
        },
        select: { amount: true },
      });
      const todayCollections = todayPayments.reduce(
        (sum, p) => sum.add(p.amount),
        new Prisma.Decimal(0),
      );

      // Pending orders count
      const pendingOrdersCount = await tx.order.count({
        where: {
          organizationId: orgId,
          status: 'pending',
        },
      });

      // Low stock products count
      const lowStockProducts = await tx.$queryRaw<Array<{ count: bigint }>>`
        SELECT COUNT(*)::bigint FROM products
        WHERE organization_id = ${orgId}::uuid
          AND stock_quantity <= reorder_level;
      `;
      const lowStockCount = Number(lowStockProducts[0]?.count || 0);

      // Total outstanding across all customers
      const customers = await tx.customer.findMany({
        where: { organizationId: orgId },
        select: { outstandingBalance: true },
      });
      const totalOutstanding = customers.reduce(
        (sum, c) => sum.add(c.outstandingBalance),
        new Prisma.Decimal(0),
      );

      return {
        todaySales: todaySales.toNumber(),
        todayCollections: todayCollections.toNumber(),
        pendingOrdersCount,
        lowStockCount,
        totalOutstanding: totalOutstanding.toNumber(),
      };
    });
  }

  async getSalesTrends(orgId: string, days = 7) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const startDate = new Date();
      startDate.setDate(startDate.getDate() - days);
      startDate.setHours(0, 0, 0, 0);

      const sales = await tx.$queryRaw<
        Array<{ date: string; total: number; order_count: bigint }>
      >`
        SELECT 
          TO_CHAR(created_at, 'YYYY-MM-DD') as date,
          COALESCE(SUM(total_amount), 0)::float as total,
          COUNT(*)::bigint as order_count
        FROM orders
        WHERE organization_id = ${orgId}::uuid
          AND created_at >= ${startDate}
          AND status != 'cancelled'
        GROUP BY TO_CHAR(created_at, 'YYYY-MM-DD')
        ORDER BY date ASC;
      `;

      return sales.map((s) => ({
        date: s.date,
        total: s.total,
        orderCount: Number(s.order_count),
      }));
    });
  }

  async getSalesmanLeaderboard(orgId: string) {
    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      const salesmen = await tx.organizationMembership.findMany({
        where: { organizationId: orgId, role: 'salesman' },
        include: {
          user: { select: { fullName: true, phone: true } },
          orders: {
            where: { status: { not: 'cancelled' } },
            select: { totalAmount: true },
          },
          payments: {
            select: { amount: true },
          },
        },
      });

      return salesmen.map((s) => {
        const totalSales = s.orders.reduce(
          (sum, o) => sum.add(o.totalAmount),
          new Prisma.Decimal(0),
        );
        const totalCollections = s.payments.reduce(
          (sum, p) => sum.add(p.amount),
          new Prisma.Decimal(0),
        );
        return {
          salesmanId: s.id,
          name: s.user.fullName,
          phone: s.user.phone,
          area: s.area,
          monthlyTarget: s.monthlyTarget ? s.monthlyTarget.toNumber() : 0,
          totalSales: totalSales.toNumber(),
          totalCollections: totalCollections.toNumber(),
        };
      });
    });
  }
}
