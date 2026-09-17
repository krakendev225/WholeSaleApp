import {
  Injectable,
  BadRequestException,
} from '@nestjs/common';
import { Prisma, PaymentType, SyncStatus, LedgerEntryType, ProductUnit } from '@prisma/client';
import { TenantPrismaService } from '../prisma/tenant-prisma.service';
import { SyncOrderDto, SyncOrdersBatchDto } from './dto/order.dto';
import { validateQuantityForUnit } from '../common/utils/quantity-validator.util';

@Injectable()
export class OrderSyncService {
  constructor(private readonly tenantPrisma: TenantPrismaService) {}

  async syncBatch(
    orgId: string,
    salesmanId: string,
    dto: SyncOrdersBatchDto,
  ) {
    const results = [];
    for (const orderDto of dto.orders) {
      try {
        const res = await this.syncSingleOrder(orgId, salesmanId, orderDto);
        results.push(res);
      } catch (err: any) {
        results.push({
          id: orderDto.id,
          status: 'failed',
          error: err.message || 'Sync failed',
        });
      }
    }
    return results;
  }

  async syncSingleOrder(
    orgId: string,
    salesmanId: string,
    dto: SyncOrderDto,
  ) {
    const now = new Date();
    const createdAt = new Date(dto.createdAt);
    const minDate = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const maxDate = new Date(now.getTime() + 10 * 60 * 1000);

    if (createdAt < minDate || createdAt > maxDate) {
      throw new BadRequestException(
        `Order ${dto.id} creation timestamp outside acceptable sanity window`,
      );
    }

    return this.tenantPrisma.runInTenantContext(orgId, async (tx) => {
      // 1. Explicit Customer verification (never trust foreign keys alone)
      const customer = await tx.customer.findUnique({
        where: { id: dto.customerId },
      });
      if (!customer || customer.organizationId !== orgId) {
        throw new BadRequestException(`Customer ${dto.customerId} not found`);
      }

      // 2. Calculate authoritative server totals using Prisma.Decimal
      const productIds = dto.items.map((i) => i.productId);
      const catalogProducts = await tx.product.findMany({
        where: { id: { in: productIds }, organizationId: orgId },
      });

      let totalAmount = new Prisma.Decimal(0);
      const itemsData = dto.items.map((item) => {
        if (!Number.isFinite(item.quantity) || item.quantity <= 0) {
          throw new BadRequestException(
            `Quantity for product ${item.productId} must be greater than zero`,
          );
        }

        const prod = catalogProducts.find((p) => p.id === item.productId);

        if (!prod) {
          throw new BadRequestException(
            `Product ${item.productId} not found`,
          );
        }

        const quantity = new Prisma.Decimal(item.quantity);

        validateQuantityForUnit(
          prod.unit,
          quantity,
          `Quantity for ${prod.name}`,
        );

        const lineTotal = prod.unitPrice.mul(quantity);
        totalAmount = totalAmount.add(lineTotal);

        return {
          productId: prod.id,
          quantity: item.quantity,
          unitPrice: prod.unitPrice,
        };
      });

      // 3. Atomic insert with conflict suppression: transaction is NEVER aborted
      const inserted = await tx.$queryRaw<{ id: string }[]>`
        INSERT INTO orders (
          id, organization_id, customer_id, salesman_id, status,
          payment_type, total_amount, sync_status, created_at, synced_at
        )
        VALUES (
          ${dto.id}::uuid, ${orgId}::uuid, ${dto.customerId}::uuid, ${salesmanId}::uuid,
          'pending'::"OrderStatus", ${dto.paymentType}::"PaymentType",
          ${totalAmount}::numeric, 'synced'::"SyncStatus",
          ${createdAt}, ${now}
        )
        ON CONFLICT (id) DO NOTHING
        RETURNING id;
      `;

      if (inserted.length === 0) {
        // Already synced in a previous request: query existing order on the healthy transaction
        const existing = await tx.order.findUnique({
          where: { id: dto.id },
          include: { items: true },
        });

        // If existing is null under RLS, the UUID collides with an external tenant!
        if (!existing) {
          throw new BadRequestException(
            `Order ID collision: ID ${dto.id} is already taken by another entity`,
          );
        }

        return { id: dto.id, status: 'already_synced', order: existing };
      }

      // 3. New insertion: insert order items
      for (const item of itemsData) {
        await tx.orderItem.create({
          data: {
            orderId: dto.id,
            productId: item.productId,
            quantity: item.quantity,
            unitPrice: item.unitPrice,
          },
        });
      }

      // 4. Post to customer sub-ledger if credit sale
      if (dto.paymentType === PaymentType.credit) {
        await tx.customer.update({
          where: { id: dto.customerId },
          data: { outstandingBalance: { increment: totalAmount } },
        });

        await tx.ledgerEntry.create({
          data: {
            organizationId: orgId,
            customerId: dto.customerId,
            type: LedgerEntryType.debit,
            amount: totalAmount,
            description: `Credit Sale - Order ${dto.id.slice(0, 8)}`,
            relatedOrderId: dto.id,
            createdAt: createdAt,
          },
        });
      }

      const createdOrder = await tx.order.findUnique({
        where: { id: dto.id },
        include: { items: true },
      });

      return { id: dto.id, status: 'synced', order: createdOrder };
    });
  }
}
