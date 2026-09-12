import {
  Injectable,
  UnauthorizedException,
  ConflictException,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcrypt';
import * as crypto from 'crypto';
import { PrismaService } from '../prisma/prisma.service';
import { OrgRole, Prisma } from '@prisma/client';
import {
  RegisterOwnerDto,
  RegisterSalesmanDto,
  LoginDto,
  RefreshTokenDto,
  SwitchOrgDto,
  ResetPasswordDto,
} from './dto/auth.dto';
import { JwtPayload } from './strategies/jwt.strategy';
import { generateJoinCode } from '../common/utils/join-code.util';

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwtService: JwtService,
  ) {}

  private hashToken(token: string): string {
    return crypto.createHash('sha256').update(token).digest('hex');
  }

  private async generateUniqueJoinCode(tx: any): Promise<string> {
    for (let attempt = 0; attempt < 10; attempt++) {
      const code = generateJoinCode(8);
      const existing = await tx.organization.findUnique({
        where: { joinCode: code },
      });
      if (!existing) {
        return code;
      }
    }
    throw new ConflictException('Failed to allocate a unique join code. Please try again.');
  }

  async registerOwner(dto: RegisterOwnerDto) {
    const existingUser = await this.prisma.user.findUnique({
      where: { phone: dto.phone },
    });
    if (existingUser) {
      throw new ConflictException('This phone number is already registered');
    }

    const passwordHash = await bcrypt.hash(dto.password, 10);
    const slug = dto.organizationName
      .toLowerCase()
      .replace(/[^a-z0-9]/g, '-')
      .replace(/-+/g, '-')
      .concat('-', Math.floor(1000 + Math.random() * 9000).toString());

    return this.prisma.$transaction(async (tx) => {
      const joinCode = await this.generateUniqueJoinCode(tx);

      // Organization is the tenant root (no RLS filter on itself)
      const org = await tx.organization.create({
        data: {
          name: dto.organizationName,
          slug,
          joinCode,
        },
      });

      // Set tenant context before creating membership (since FORCE RLS applies to org-scoped tables)
      await tx.$executeRawUnsafe(
        `SELECT set_config('app.current_org_id', $1, true)`,
        org.id,
      );

      const user = await tx.user.create({
        data: {
          phone: dto.phone,
          email: dto.email,
          fullName: dto.fullName,
          passwordHash,
        },
      });

      const membership = await tx.organizationMembership.create({
        data: {
          organizationId: org.id,
          userId: user.id,
          role: OrgRole.owner,
        },
      });

      const tokens = await this.generateAuthTokens(user, membership, org.id, undefined, tx);
      return {
        ...tokens,
        organization: {
          id: org.id,
          name: org.name,
          slug: org.slug,
          joinCode: org.joinCode,
        },
      };
    });
  }

  async registerSalesman(dto: RegisterSalesmanDto) {
    // 1. Phone uniqueness check
    const existingUser = await this.prisma.user.findUnique({
      where: { phone: dto.phone },
    });
    if (existingUser) {
      throw new ConflictException('This phone number is already registered');
    }

    // 2. Validate join code
    const org = await this.prisma.organization.findUnique({
      where: { joinCode: dto.joinCode.toUpperCase().trim() },
    });
    if (!org) {
      throw new BadRequestException('Invalid organization join code');
    }

    const passwordHash = await bcrypt.hash(dto.password, 10);

    return this.prisma.$transaction(async (tx) => {
      // Set tenant context for the organization before creating membership
      await tx.$executeRawUnsafe(
        `SELECT set_config('app.current_org_id', $1, true)`,
        org.id,
      );

      const user = await tx.user.create({
        data: {
          phone: dto.phone,
          email: dto.email,
          fullName: dto.fullName,
          passwordHash,
        },
      });

      const membership = await tx.organizationMembership.create({
        data: {
          organizationId: org.id,
          userId: user.id,
          role: OrgRole.salesman,
        },
      });

      const tokens = await this.generateAuthTokens(user, membership, org.id, undefined, tx);
      return {
        ...tokens,
        organization: {
          id: org.id,
          name: org.name,
          slug: org.slug,
        },
      };
    });
  }

  async login(dto: LoginDto) {
    const user = await this.prisma.user.findUnique({
      where: { phone: dto.phone },
      include: {
        memberships: {
          include: { organization: true },
        },
      },
    });

    if (!user) {
      throw new UnauthorizedException('Invalid phone number or password');
    }

    const isMatch = await bcrypt.compare(dto.password, user.passwordHash);
    if (!isMatch) {
      throw new UnauthorizedException('Invalid phone number or password');
    }

    if (!user.memberships || user.memberships.length === 0) {
      throw new UnauthorizedException('User does not belong to any organization');
    }

    // Default to the first organization membership
    const activeMembership = user.memberships[0];

    return this.generateAuthTokens(
      user,
      activeMembership,
      activeMembership.organizationId,
      dto.deviceInfo,
    );
  }

  async refreshToken(dto: RefreshTokenDto) {
    const tokenHash = this.hashToken(dto.refreshToken);

    const stored = await this.prisma.refreshToken.findFirst({
      where: {
        tokenHash,
        revokedAt: null,
        expiresAt: { gt: new Date() },
      },
      include: {
        user: {
          include: {
            memberships: {
              include: { organization: true },
            },
          },
        },
      },
    });

    if (!stored || !stored.user) {
      throw new UnauthorizedException('Invalid or expired refresh token');
    }

    // Atomic compare-and-set: only the first concurrent request can revoke this token
    const revoked = await this.prisma.refreshToken.updateMany({
      where: {
        id: stored.id,
        revokedAt: null,
      },
      data: {
        revokedAt: new Date(),
      },
    });

    if (revoked.count !== 1) {
      throw new UnauthorizedException('Token already used or concurrent refresh detected');
    }

    // ONLY NOW issue the replacement token pair
    const activeMembership = stored.user.memberships[0];
    return this.generateAuthTokens(
      stored.user,
      activeMembership,
      activeMembership.organizationId,
      stored.deviceInfo,
    );
  }

  async logout(refreshToken: string) {
    const tokenHash = this.hashToken(refreshToken);
    await this.prisma.refreshToken.updateMany({
      where: { tokenHash, revokedAt: null },
      data: { revokedAt: new Date() },
    });
    return { message: 'Logged out successfully' };
  }

  async switchOrganization(userId: string, dto: SwitchOrgDto) {
    const membership = await this.prisma.organizationMembership.findUnique({
      where: {
        organizationId_userId: {
          organizationId: dto.organizationId,
          userId,
        },
      },
      include: { user: true },
    });

    if (!membership) {
      throw new UnauthorizedException('User does not belong to this organization');
    }

    return this.generateAuthTokens(membership.user, membership, dto.organizationId);
  }

  async resetMemberPassword(
    organizationId: string,
    membershipId: string,
    dto: ResetPasswordDto,
  ) {
    const membership = await this.prisma.organizationMembership.findUnique({
      where: { id: membershipId },
    });

    if (!membership || membership.organizationId !== organizationId) {
      throw new NotFoundException('Member not found in current organization');
    }

    const passwordHash = await bcrypt.hash(dto.newPassword, 10);

    return this.prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: membership.userId },
        data: { passwordHash },
      });

      // Revoke all existing sessions/refresh tokens for security
      await tx.refreshToken.updateMany({
        where: { userId: membership.userId, revokedAt: null },
        data: { revokedAt: new Date() },
      });

      return { message: 'Password reset successfully. Active sessions revoked.' };
    });
  }

  private async generateAuthTokens(
    user: { id: string; phone: string; fullName: string },
    membership: { id: string; role: OrgRole; area?: string | null },
    organizationId: string,
    deviceInfo?: string,
    client?: Prisma.TransactionClient | PrismaService,
  ) {
    const payload: JwtPayload = {
      sub: user.id,
      phone: user.phone,
      orgId: organizationId,
      membershipId: membership.id,
      role: membership.role as 'owner' | 'salesman',
    };

    const accessToken = this.jwtService.sign(payload, {
      secret:
        process.env.JWT_SECRET || 'wholesalehub_jwt_super_secret_access_key_change_in_prod_2026',
      expiresIn: 900, // 15 mins in seconds
    });

    const rawRefreshToken = crypto.randomBytes(40).toString('hex');
    const tokenHash = this.hashToken(rawRefreshToken);
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000); // 30 days

    const db = client || this.prisma;
    await db.refreshToken.create({
      data: {
        userId: user.id,
        tokenHash,
        expiresAt,
        deviceInfo: deviceInfo || null,
      },
    });

    return {
      accessToken,
      refreshToken: rawRefreshToken,
      expiresIn: 900, // 15 mins in seconds
      user: {
        id: user.id,
        phone: user.phone,
        fullName: user.fullName,
        role: membership.role,
        organizationId,
        membershipId: membership.id,
        assignedArea: membership.area,
      },
    };
  }
}
