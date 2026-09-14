import {
  Injectable,
  NotFoundException,
  ConflictException,
} from '@nestjs/common';
import { OrgRole } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { generateJoinCode } from '../common/utils/join-code.util';

@Injectable()
export class OrganizationsService {
  constructor(private readonly prisma: PrismaService) {}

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
}
