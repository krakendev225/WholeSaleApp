import {
  Injectable,
  ConflictException,
  NotFoundException,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { CreateCustomerDto } from './dto/customer.dto';
import { CurrentUserPayload } from '../common/decorators/current-user.decorator';

@Injectable()
export class CustomersService {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async findAll(user: CurrentUserPayload) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const where: Prisma.CustomerWhereInput = {
          organizationId: user.organizationId,
        };

        // If Salesman, restrict customer list strictly to assigned route shops
        if (user.role === 'salesman') {
          where.assignedSalesmanId = user.membershipId;
        }

        return tx.customer.findMany({
          where,
          include: {
            assignedSalesman: {
              include: { user: { select: { fullName: true, phone: true } } },
            },
          },
          orderBy: { name: 'asc' },
        });
      },
    );
  }

  async findOne(user: CurrentUserPayload, id: string) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const customer = await tx.customer.findUnique({
          where: { id },
          include: {
            assignedSalesman: {
              include: { user: { select: { fullName: true, phone: true } } },
            },
            orders: {
              orderBy: { createdAt: 'desc' },
              take: 10,
            },
          },
        });

        if (!customer || customer.organizationId !== user.organizationId) {
          throw new NotFoundException('Customer not found');
        }

        return customer;
      },
    );
  }

  async getLedger(user: CurrentUserPayload, customerId: string) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const customer = await tx.customer.findUnique({
          where: { id: customerId },
        });

        if (!customer || customer.organizationId !== user.organizationId) {
          throw new NotFoundException('Customer not found');
        }

        const entries = await tx.ledgerEntry.findMany({
          where: {
            customerId,
            organizationId: user.organizationId,
          },
          orderBy: { createdAt: 'desc' },
        });

        return {
          customer: {
            id: customer.id,
            name: customer.name,
            outstandingBalance: customer.outstandingBalance,
            creditLimit: customer.creditLimit,
          },
          entries,
        };
      },
    );
  }

  async create(user: CurrentUserPayload, dto: CreateCustomerDto) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        if (dto.phone) {
          const existing = await tx.customer.findUnique({
            where: {
              organizationId_phone: {
                organizationId: user.organizationId,
                phone: dto.phone,
              },
            },
          });
          if (existing) {
            throw new ConflictException(
              `Customer with phone ${dto.phone} already exists in organization`,
            );
          }
        }

        // If Salesman is creating the customer, auto-assign to themselves
        const assignedSalesmanId =
          user.role === 'salesman'
            ? user.membershipId
            : dto.assignedSalesmanId || null;

        return tx.customer.create({
          data: {
            organizationId: user.organizationId,
            name: dto.name,
            phone: dto.phone,
            address: dto.address,
            creditLimit: new Prisma.Decimal(dto.creditLimit || 0),
            outstandingBalance: new Prisma.Decimal(0),
            assignedSalesmanId,
          },
        });
      },
    );
  }
}
