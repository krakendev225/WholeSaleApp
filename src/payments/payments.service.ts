import {
  Injectable,
  BadRequestException,
  NotFoundException,
  ForbiddenException,
} from '@nestjs/common';
import { Prisma, LedgerEntryType } from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import {
  CreatePaymentDto,
  SyncPaymentDto,
  SyncPaymentsBatchDto,
} from './dto/payment.dto';
import { CurrentUserPayload } from '../common/decorators/current-user.decorator';

@Injectable()
export class PaymentsService {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async findAll(user: CurrentUserPayload) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const where: Prisma.PaymentWhereInput = {
          organizationId: user.organizationId,
        };
        if (user.role === 'salesman') {
          where.salesmanId = user.membershipId;
        }

        return tx.payment.findMany({
          where,
          include: {
            customer: { select: { id: true, name: true, phone: true } },
            salesman: {
              include: { user: { select: { fullName: true, phone: true } } },
            },
          },
          orderBy: { createdAt: 'desc' },
        });
      },
    );
  }

  async create(user: CurrentUserPayload, dto: CreatePaymentDto) {
    return this.tenantPrisma.runInTenantContext(
      user.organizationId,
      async (tx) => {
        const customer = await tx.customer.findUnique({
          where: { id: dto.customerId },
        });

        if (!customer || customer.organizationId !== user.organizationId) {
          throw new NotFoundException('Customer not found');
        }

        if (
          user.role === 'salesman' &&
          customer.assignedSalesmanId !== user.membershipId
        ) {
          throw new ForbiddenException(
            'Salesman can only collect payments for assigned customers',
          );
        }

        const paymentAmount = new Prisma.Decimal(dto.amount);

        // 1. Create payment record
        const payment = await tx.payment.create({
          data: {
            organizationId: user.organizationId,
            customerId: dto.customerId,
            salesmanId: user.membershipId,
            amount: paymentAmount,
            method: dto.method || 'cash',
            notes: dto.notes,
          },
        });

        // 2. Decrement customer outstanding balance (materialized balance)
        await tx.customer.update({
          where: { id: dto.customerId },
          data: { outstandingBalance: { decrement: paymentAmount } },
        });

        // 3. Post authoritatively to sub-ledger (credit entry)
        await tx.ledgerEntry.create({
          data: {
            organizationId: user.organizationId,
            customerId: dto.customerId,
            type: LedgerEntryType.credit,
            amount: paymentAmount,
            description: `Payment Received (${dto.method || 'cash'}) - Rec ${payment.id.slice(0, 8)}`,
          },
        });

        return payment;
      },
    );
  }

  async syncBatch(
    orgId: string,
    salesmanId: string,
    dto: SyncPaymentsBatchDto,
  ) {
    const results = [];
    for (const paymentDto of dto.payments) {
      try {
        const res = await this.syncSinglePayment(orgId, salesmanId, paymentDto);
        results.push(res);
      } catch (err: any) {
        results.push({
          id: paymentDto.id,
          status: 'failed',
          error: err.message || 'Sync failed',
        });
      }
    }
    return results;
  }

  async syncSinglePayment(
    orgId: string,
    salesmanId: string,
    dto: SyncPaymentDto,
  ) {
    const now = new Date();
    const createdAt = new Date(dto.createdAt);
    const minDate = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const maxDate = new Date(now.getTime() + 10 * 60 * 1000);

    if (createdAt < minDate || createdAt > maxDate) {
      throw new BadRequestException(
        `Payment ${dto.id} creation timestamp outside acceptable sanity window`,
      );
    }

    if (dto.amount <= 0 || isNaN(dto.amount)) {
      throw new BadRequestException('Payment amount must be greater than zero');
    }

    const paymentAmount = new Prisma.Decimal(dto.amount);

    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      // 1. Explicit Customer verification (never trust foreign keys alone)
      const customer = await tx.customer.findUnique({
        where: { id: dto.customerId },
      });
      if (!customer || customer.organizationId !== orgId) {
        throw new BadRequestException(`Customer ${dto.customerId} not found`);
      }

      // 2. Atomic insert with conflict suppression: transaction is NEVER aborted
      const inserted = await tx.$queryRaw<{ id: string }[]>`
        INSERT INTO payments (
          id, organization_id, customer_id, salesman_id,
          amount, method, notes, created_at, synced_at
        )
        VALUES (
          ${dto.id}::uuid, ${orgId}::uuid, ${dto.customerId}::uuid, ${salesmanId}::uuid,
          ${paymentAmount}::numeric, ${dto.method || 'cash'},
          ${dto.notes || null}, ${createdAt}, ${now}
        )
        ON CONFLICT (id) DO NOTHING
        RETURNING id;
      `;

      if (inserted.length === 0) {
        // Already synced: query existing payment without error
        const existing = await tx.payment.findUnique({ where: { id: dto.id } });

        // If existing is null under RLS, the UUID collides with an external tenant!
        if (!existing) {
          throw new BadRequestException(
            `Payment ID collision: ID ${dto.id} is already taken by another entity`,
          );
        }

        return { id: dto.id, status: 'already_synced', payment: existing };
      }

      // Update customer outstanding balance
      await tx.customer.update({
        where: { id: dto.customerId },
        data: { outstandingBalance: { decrement: paymentAmount } },
      });

      // Authoritative sub-ledger entry
      await tx.ledgerEntry.create({
        data: {
          organizationId: orgId,
          customerId: dto.customerId,
          type: LedgerEntryType.credit,
          amount: paymentAmount,
          description: `Payment Received (${dto.method || 'cash'}) - Rec ${dto.id.slice(0, 8)}`,
          createdAt,
        },
      });

      const createdPayment = await tx.payment.findUnique({ where: { id: dto.id } });
      return { id: dto.id, status: 'synced', payment: createdPayment };
    });
  }
}
