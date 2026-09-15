import {
  Injectable,
  NotFoundException,
  ConflictException,
} from '@nestjs/common';
import { OrgRole } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { generateJoinCode } from '../common/utils/join-code.util';

@Injectable()
export class OrganizationsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly tenantPrisma: TenantPrismaService,
  ) {}

  /**
   * Public endpoint to verify an organization name by joinCode before completing salesman registration.
   */
  async lookupByJoinCode(code: string) {
    if (!code) {
      throw new NotFoundException('Join code is required');
    }

    const org = await this.prisma.organization.findUnique({
      where: { joinCode: code.toUpperCase().trim() },
      select: { id: true, name: true },
    });

    if (!org) {
      throw new NotFoundException('Organization not found for this join code');
    }

    return {
      id: org.id,
      name: org.name,
    };
  }

  async getMyOrganization(orgId: string) {
    const org = await this.prisma.organization.findUnique({
      where: { id: orgId },
      select: {
        id: true,
        name: true,
        joinCode: true,
      },
    });

    if (!org) {
      throw new NotFoundException('Organization not found');
    }

    return org;
  }

  /**
   * Owner-only endpoint to regenerate the join code and immediately invalidate the old code.
   */
  async regenerateJoinCode(orgId: string) {
    const org = await this.prisma.organization.findUnique({
      where: { id: orgId },
    });

    if (!org) {
      throw new NotFoundException('Organization not found');
    }

    let newCode = '';
    for (let attempt = 0; attempt < 10; attempt++) {
      const candidate = generateJoinCode(8);
      const existing = await this.prisma.organization.findUnique({
        where: { joinCode: candidate },
      });
      if (!existing) {
        newCode = candidate;
        break;
      }
    }

    if (!newCode) {
      throw new ConflictException('Failed to allocate a unique join code. Please try again.');
    }

    const updated = await this.prisma.organization.update({
      where: { id: orgId },
      data: { joinCode: newCode },
      select: { id: true, name: true, joinCode: true },
    });

    return {
      joinCode: updated.joinCode,
    };
  }

  async getMembers(orgId: string) {
    return this.prisma.organizationMembership.findMany({
      where: {
        organizationId: orgId,
        role: OrgRole.salesman,
      },
      select: {
        id: true,
        userId: true,
        role: true,
        area: true,
        monthlyTarget: true,
        user: {
          select: {
            id: true,
            fullName: true,
            phone: true,
            email: true,
          },
        },
      },
      orderBy: {
        createdAt: 'asc',
      },
    });
  }

  async getMemberStats(orgId: string, membershipId: string) {
    const salesman = await this.prisma.organizationMembership.findFirst({
      where: {
        id: membershipId,
        organizationId: orgId,
        role: OrgRole.salesman,
      },
    });

    if (!salesman) {
      throw new NotFoundException('Salesman not found');
    }

    const now = new Date();

    const todayStart = new Date(now);
    todayStart.setHours(0, 0, 0, 0);

    const monthStart = new Date(now);
    monthStart.setDate(1);
    monthStart.setHours(0, 0, 0, 0);

    const [
      todaySalesResult,
      monthlySalesResult,
      todayCollectionsResult,
      monthlyCollectionsResult,
      activeOrdersCount,
      assignedCustomerCount,
    ] = await this.tenantPrisma.runInTenantContext(
      orgId,
      async (tx) => {
        return Promise.all([
          tx.order.aggregate({
            where: {
              organizationId: orgId,
              salesmanId: membershipId,
              createdAt: { gte: todayStart },
              status: { not: 'cancelled' },
            },
            _sum: {
              totalAmount: true,
            },
          }),

          tx.order.aggregate({
            where: {
              organizationId: orgId,
              salesmanId: membershipId,
              createdAt: { gte: monthStart },
              status: { not: 'cancelled' },
            },
            _sum: {
              totalAmount: true,
            },
          }),

          tx.payment.aggregate({
            where: {
              organizationId: orgId,
              salesmanId: membershipId,
              createdAt: { gte: todayStart },
            },
            _sum: {
              amount: true,
            },
          }),

          tx.payment.aggregate({
            where: {
              organizationId: orgId,
              salesmanId: membershipId,
              createdAt: { gte: monthStart },
            },
            _sum: {
              amount: true,
            },
          }),

          tx.order.count({
            where: {
              organizationId: orgId,
              salesmanId: membershipId,
              status: {
                notIn: ['delivered', 'cancelled'],
              },
            },
          }),

          tx.customer.count({
            where: {
              organizationId: orgId,
              assignedSalesmanId: membershipId,
            },
          }),
        ]);
      },
    );

    return {
      salesmanId: membershipId,
      activeOrdersCount,
      assignedCustomerCount,
      todaySales: todaySalesResult._sum.totalAmount?.toNumber() ?? 0,
      monthlySales: monthlySalesResult._sum.totalAmount?.toNumber() ?? 0,
      todayCollections: todayCollectionsResult._sum.amount?.toNumber() ?? 0,
      monthlyCollections: monthlyCollectionsResult._sum.amount?.toNumber() ?? 0,
    };
  }
}
