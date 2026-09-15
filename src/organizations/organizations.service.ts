import {
  Injectable,
  NotFoundException,
  ConflictException,
  ForbiddenException,
} from '@nestjs/common';
import { OrgRole } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { generateJoinCode } from '../common/utils/join-code.util';
import { CurrentUserPayload } from '../common/decorators/current-user.decorator';
import { AssignSalesmanShopsDto } from './dto/assign-salesman-shops.dto';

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

  async assignSalesmanShops(
    user: CurrentUserPayload,
    membershipId: string,
    dto: AssignSalesmanShopsDto,
  ) {
    if (user.role !== 'owner') {
      throw new ForbiddenException(
        'Only organization owners can assign salesman shops',
      );
    }

    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const salesman = await tx.organizationMembership.findFirst({
          where: {
            id: membershipId,
            organizationId: user.organizationId,
            role: OrgRole.salesman,
          },
        });

        if (!salesman) {
          throw new NotFoundException('Salesman not found');
        }

        const customerIds = dto.customerIds;

        if (customerIds.length > 0) {
          const customers = await tx.customer.findMany({
            where: {
              organizationId: user.organizationId,
              id: {
                in: customerIds,
              },
            },
            select: {
              id: true,
            },
          });

          const foundCustomerIds = new Set(
            customers.map((customer) => customer.id),
          );

          const invalidCustomerIds = customerIds.filter(
            (customerId) => !foundCustomerIds.has(customerId),
          );

          if (invalidCustomerIds.length > 0) {
            throw new NotFoundException(
              'One or more shops were not found in this organization',
            );
          }
        }

        // Remove shops that were previously assigned to this salesman
        // but are no longer included in the submitted selection.
        await tx.customer.updateMany({
          where: {
            organizationId: user.organizationId,
            assignedSalesmanId: membershipId,
            ...(customerIds.length > 0
              ? {
                  id: {
                    notIn: customerIds,
                  },
                }
              : {}),
          },
          data: {
            assignedSalesmanId: null,
          },
        });

        // Assign all selected shops to this salesman.
        // If a selected shop belonged to another salesman,
        // this safely transfers it.
        if (customerIds.length > 0) {
          await tx.customer.updateMany({
            where: {
              organizationId: user.organizationId,
              id: {
                in: customerIds,
              },
            },
            data: {
              assignedSalesmanId: membershipId,
            },
          });
        }

        const assignedCustomers = await tx.customer.findMany({
          where: {
            organizationId: user.organizationId,
            assignedSalesmanId: membershipId,
          },
          select: {
            id: true,
            name: true,
            phone: true,
            address: true,
            creditLimit: true,
            outstandingBalance: true,
          },
          orderBy: {
            name: 'asc',
          },
        });

        return {
          salesmanId: membershipId,
          assignedCustomerCount: assignedCustomers.length,
          customers: assignedCustomers,
        };
      },
    );
  }

  async updateSalesmanTarget(
    user: CurrentUserPayload,
    membershipId: string,
    monthlyTarget: number,
  ) {
    if (user.role !== 'owner') {
      throw new ForbiddenException(
        'Only organization owners can update salesman targets',
      );
    }

    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const membership = await tx.organizationMembership.findFirst({
          where: {
            id: membershipId,
            organizationId: user.organizationId,
            role: OrgRole.salesman,
          },
          select: {
            id: true,
            monthlyTarget: true,
            user: {
              select: {
                fullName: true,
              },
            },
          },
        });

        if (!membership) {
          throw new NotFoundException('Salesman not found');
        }

        const updated = await tx.organizationMembership.update({
          where: {
            id: membership.id,
          },
          data: {
            monthlyTarget,
          },
          select: {
            id: true,
            monthlyTarget: true,
            user: {
              select: {
                fullName: true,
              },
            },
          },
        });

        return {
          salesmanId: updated.id,
          salesmanName: updated.user.fullName,
          monthlyTarget: Number(updated.monthlyTarget ?? 0),
        };
      },
    );
  }

  async updateSalesmanArea(
    user: CurrentUserPayload,
    membershipId: string,
    area?: string,
  ) {
    if (user.role !== 'owner') {
      throw new ForbiddenException(
        'Only organization owners can update salesman areas',
      );
    }

    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const membership = await tx.organizationMembership.findFirst({
          where: {
            id: membershipId,
            organizationId: user.organizationId,
            role: OrgRole.salesman,
          },
          select: {
            id: true,
            user: {
              select: {
                fullName: true,
              },
            },
          },
        });

        if (!membership) {
          throw new NotFoundException('Salesman not found');
        }

        const normalizedArea = area?.trim() || null;

        const updated = await tx.organizationMembership.update({
          where: {
            id: membership.id,
          },
          data: {
            area: normalizedArea,
          },
          select: {
            id: true,
            area: true,
            user: {
              select: {
                fullName: true,
              },
            },
          },
        });

        return {
          salesmanId: updated.id,
          salesmanName: updated.user.fullName,
          area: updated.area,
        };
      },
    );
  }
}



